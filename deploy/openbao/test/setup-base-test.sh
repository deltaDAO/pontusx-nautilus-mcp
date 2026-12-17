#!/bin/sh
# Regression test of `setup.sh base` around case_sensitive_alias on a new Kubernetes auth
# mount (GHSA-fgmw-h9wp-wc7g). A stub `bao` CLI stands in for the server; it reports
# version BAO_STUB_VERSION (default 2.6.6, which passes the version precheck), and the tune
# read-back is controlled by BAO_STUB_TUNE:
#   ignore  the server accepts the field but ignores it (reads back false)
#   apply   the server applies it (reads back true)
#   deny    reading the tune endpoint is denied
#   flaky   the first read fails with a transient error, later reads return true
# Requires jq.
# Run: sh deploy/openbao/test/setup-base-test.sh
set -eu
command -v jq >/dev/null 2>&1 || { echo "setup-base-test.sh: jq is required" >&2; exit 1; }

HERE="$(cd "$(dirname "$0")" && pwd)"
SETUP="${HERE}/../setup.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
mkdir -p "${WORK}/bin"

cat > "${WORK}/bin/bao" <<'STUB'
#!/bin/sh
# Stub of the bao CLI for setup-base-test.sh. State: one file per auth mount in $BAO_STUB_STATE.
set -eu
S="${BAO_STUB_STATE}"
V="${BAO_STUB_VERSION:-2.6.6}"
printf '%s\n' "$*" >> "$S/calls"
mounts_json() {
  printf '{"token/":{"type":"token"}'
  for f in "$S"/auth.*; do
    [ -e "$f" ] || continue
    printf ',"%s/":{"type":"kubernetes"}' "${f##*/auth.}"
  done
  printf '}\n'
}
case "$*" in
  "token lookup") exit 0 ;;
  "status -format=json") printf '{\n  "sealed": false,\n  "version": "%s"\n}\n' "$V" ;;
  "status") printf 'Sealed          false\nVersion         %s\n' "$V" ;;
  "auth list -format=json") mounts_json ;;
  "secrets list -format=json") printf '{}\n' ;;
  "audit list -format=json") printf '{"file/":{"type":"file"}}\n' ;;
  "audit list") printf 'file/  file\n' ;;
  plugin\ register\ *|secrets\ enable\ *|secrets\ tune\ *|plugin\ reload\ *) exit 0 ;;
  policy\ write\ *) cat >/dev/null ;;
  "write sys/auth/"*" -")
    m="${2#sys/auth/}"
    [ ! -e "$S/auth.$m" ] || { cat >/dev/null; echo "path is already in use at $m/" >&2; exit 2; }
    # Keep the creation payload for the test to inspect. A server that applies the field
    # sets it only when the request's config carries case_sensitive_alias as boolean true.
    cat > "$S/create.$m.json"
    echo false > "$S/auth.$m"
    if [ "${BAO_STUB_TUNE}" != ignore ] &&
      jq -e '.config.case_sensitive_alias == true' "$S/create.$m.json" >/dev/null; then
      echo true > "$S/auth.$m"
    fi ;;
  "read -format=json sys/auth/"*"/tune")
    m="${3#sys/auth/}"; m="${m%/tune}"
    case "${BAO_STUB_TUNE}" in
      deny) echo "Error reading sys/auth/$m/tune: Code: 403. Errors: * permission denied" >&2; exit 2 ;;
      flaky)
        if [ ! -e "$S/flaky.done" ]; then
          : > "$S/flaky.done"; echo "Error reading sys/auth/$m/tune: Code: 503. Errors: * standby" >&2; exit 2
        fi ;;
    esac
    [ -e "$S/auth.$m" ] || { echo "No value found at sys/auth/$m/tune" >&2; exit 2; }
    printf '{\n  "data": {\n    "case_sensitive_alias": %s,\n    "default_lease_ttl": 2764800\n  }\n}\n' "$(cat "$S/auth.$m")" ;;
  "auth disable "*) m="${3%/}"; rm -f "$S/auth.$m" ;;
  write\ auth/*) exit 0 ;;
  write\ *) exit 0 ;;
  *) echo "bao stub: unexpected call: $*" >&2; exit 64 ;;
esac
STUB
chmod +x "${WORK}/bin/bao"

fails=0
pass() { printf 'ok   %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*"; fails=$((fails + 1)); }

# run_base <tune mode> <state dir> [server version] -> sets rc and out
run_base() {
  mkdir -p "$2"
  set +e
  out="$(PATH="${WORK}/bin:${PATH}" BAO_STUB_STATE="$2" BAO_STUB_TUNE="$1" \
    BAO_STUB_VERSION="${3:-2.6.6}" \
    BAO_TOKEN=stub PLUGIN_SHA256=0000000000000000000000000000000000000000000000000000000000000000 \
    K8S_NAMESPACE=nautilus-mcp GATEWAY_SA=nautilus-mcp-gateway K8S_AUTH_MOUNT=kubernetes \
    sh "${SETUP}" base 2>&1)"
  rc=$?
  set -e
}
has_mount() { [ -e "$1/auth.kubernetes" ]; }
# created_tuned <state dir>: the mount was created as a kubernetes mount whose config sets
# case_sensitive_alias to boolean true.
created_tuned() {
  jq -e '.type == "kubernetes" and .config.case_sensitive_alias == true' \
    "$1/create.kubernetes.json" >/dev/null 2>&1
}

# 1. The server accepts and ignores the field: every run fails and leaves no mount.
st="${WORK}/ignore"
for run in 1 2; do
  run_base ignore "$st"
  if [ "$rc" -ne 0 ] && ! has_mount "$st" && printf '%s' "$out" | grep -q 'ignored case_sensitive_alias.*mount removed'; then
    pass "ignore, run $run: fails, mount removed"
  else
    fail "ignore, run $run: rc=$rc mount=$(has_mount "$st" && echo present || echo absent)"; printf '%s\n' "$out"
  fi
done

# 2. The server applies the field: base succeeds and keeps the mount, without a warning.
st="${WORK}/apply"
run_base apply "$st"
if [ "$rc" -eq 0 ] && has_mount "$st" && created_tuned "$st" && ! printf '%s' "$out" | grep -q WARNING; then
  pass "apply: succeeds, mount created with case_sensitive_alias true and kept"
else
  fail "apply: rc=$rc payload=$(cat "$st/create.kubernetes.json" 2>/dev/null || echo none)"; printf '%s\n' "$out"
fi

# 3. The read-back is denied: not reported as false, the new mount is kept; a rerun warns
#    that it could not verify (not that the mount is case-insensitive).
st="${WORK}/deny"
run_base deny "$st"
if [ "$rc" -ne 0 ] && has_mount "$st" && printf '%s' "$out" | grep -q 'could not verify' &&
  ! printf '%s' "$out" | grep -q 'mount removed'; then
  pass "deny: fails as unverified, mount kept"
else
  fail "deny: rc=$rc"; printf '%s\n' "$out"
fi
run_base deny "$st"
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q 'WARNING: could not verify' &&
  ! printf '%s' "$out" | grep -q 'case-insensitively'; then
  pass "deny, rerun: warns that it could not verify"
else
  fail "deny, rerun: rc=$rc"; printf '%s\n' "$out"
fi

# 4. A transient read failure is retried.
st="${WORK}/flaky"
run_base flaky "$st"
if [ "$rc" -eq 0 ] && has_mount "$st"; then
  pass "flaky: retried, succeeds"
else
  fail "flaky: rc=$rc"; printf '%s\n' "$out"
fi

# 5. An existing mount without the setting is only reported.
st="${WORK}/existing"
mkdir -p "$st"; echo false > "$st/auth.kubernetes"
run_base apply "$st"
if [ "$rc" -eq 0 ] && has_mount "$st" && printf '%s' "$out" | grep -q 'WARNING: auth mount kubernetes/ matches aliases case-insensitively'; then
  pass "existing untuned mount: warns, kept"
else
  fail "existing untuned mount: rc=$rc"; printf '%s\n' "$out"
fi

# 6. Version precheck. case_sensitive_alias is applied from 2.6.6 in the 2.6 series and
#    from 2.7.3 in the 2.7 series; 2.7.0 to 2.7.2 ignore it. A server without it is refused
#    before anything is changed (no plugin registered, no mount); the others pass.
for v in 2.6.5 2.7.0 2.7.2 v2.7.2 2.7.0-beta1; do
  st="${WORK}/refuse-$v"
  run_base apply "$st" "$v"
  if [ "$rc" -ne 0 ] && ! has_mount "$st" && ! grep -q '^plugin register' "$st/calls" &&
    printf '%s' "$out" | grep -q '2.7.3 or later is required'; then
    pass "version $v: refused before any change"
  else
    fail "version $v: rc=$rc mount=$(has_mount "$st" && echo present || echo absent)"; printf '%s\n' "$out"
  fi
done
for v in 2.6.6 2.7.3 v2.7.3 2.8.0 2.10.0 3.0.0; do
  st="${WORK}/accept-$v"
  run_base apply "$st" "$v"
  if [ "$rc" -eq 0 ] && has_mount "$st" && created_tuned "$st"; then
    pass "version $v: accepted, mount created with case_sensitive_alias true"
  else
    fail "version $v: rc=$rc"; printf '%s\n' "$out"
  fi
done

# 7. An existing untuned mount on 2.7.2 is reported with the upgrade hint, not as tunable.
st="${WORK}/existing-2.7.2"
mkdir -p "$st"; echo false > "$st/auth.kubernetes"
run_base apply "$st" 2.7.2
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q 'upgrade to OpenBao 2.6.6 or later'; then
  pass "existing untuned mount on 2.7.2: warns to upgrade first"
else
  fail "existing untuned mount on 2.7.2: rc=$rc"; printf '%s\n' "$out"
fi

[ "$fails" -eq 0 ] || { echo "${fails} check(s) failed"; exit 1; }
echo "all checks passed"
