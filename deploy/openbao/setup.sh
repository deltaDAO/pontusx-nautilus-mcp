#!/bin/sh
# Configures an initialised, unsealed OpenBao for nautilus-mcp.
#
# Run by an operator, from a workstation or `kubectl exec` into an OpenBao pod, with a
# short-lived admin token. Nothing here stores a token, an unseal key or a private key:
#   - the admin token is read from BAO_TOKEN (or prompted for) and revoked at the end;
#   - the wallet key is generated INSIDE the plugin (`create-account`, POST keys); only the address
#     is printed.
#
# Usage:
#   export BAO_ADDR=https://openbao.example:8200 BAO_CACERT=/path/ca.crt
#   export PLUGIN_SHA256=<sha256 of secpsign, from the plugin image build>
#   export K8S_NAMESPACE=nautilus-mcp SIGNER_SA=nautilus-mcp-signer GATEWAY_SA=nautilus-mcp-gateway
#   ./setup.sh base                 # plugin, mounts, audit devices, gateway policy, k8s auth
#   ./setup.sh create-account       # key ceremony step: generate the wallet key in the plugin
#   WALLET_ADDRESS=0x... ./setup.sh signer   # signer policy + role bound to that address
#   ./setup.sh revoke-self          # revoke the admin token used for this session
#
# Environment (defaults in brackets):
#   BAO_ADDR, BAO_CACERT            OpenBao address and CA bundle
#   BAO_TOKEN                       admin token (prompted for when unset; never printed)
#   SECP_MOUNT [secp]               mount path of the secp256k1 plugin
#   KV_MOUNT [nautilus-secrets]     KV v2 mount of the gateway (gateway BAO_KV_MOUNT)
#   PLUGIN_NAME [secpsign]          catalog name and binary name in plugin_directory
#   PLUGIN_SHA256                   required for `base`
#   PLUGIN_VERSION [v1.0.0]         catalog version of openbao-plugin-secp256k1
#   K8S_AUTH_MOUNT [kubernetes]
#   K8S_HOST [https://kubernetes.default.svc]  API server as seen from OpenBao
#   K8S_CA_CERT_FILE, K8S_REVIEWER_JWT_FILE    only for an OpenBao outside the cluster
#   K8S_NAMESPACE, SIGNER_SA, GATEWAY_SA       ServiceAccounts of the Helm release
#   TOKEN_AUDIENCE [openbao]        audience of the projected ServiceAccount tokens
#   SIGNER_ROLE [nautilus-signer], GATEWAY_ROLE [nautilus-mcp-gateway]
#   AUDIT_SOCKET_ADDRESS            if set, warn when no socket audit device is declared
#   (audit devices are declared in the server config; `audit` only verifies them)
#   K8S_AUTH [true]                 false: write policies only, no Kubernetes auth roles
#                                   (compose development uses scoped tokens instead)
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
SECP_MOUNT="${SECP_MOUNT:-secp}"
KV_MOUNT="${KV_MOUNT:-nautilus-secrets}"
PLUGIN_NAME="${PLUGIN_NAME:-secpsign}"
PLUGIN_VERSION="${PLUGIN_VERSION:-v1.0.0}"
K8S_AUTH_MOUNT="${K8S_AUTH_MOUNT:-kubernetes}"
K8S_HOST="${K8S_HOST:-https://kubernetes.default.svc}"
TOKEN_AUDIENCE="${TOKEN_AUDIENCE:-openbao}"
SIGNER_ROLE="${SIGNER_ROLE:-nautilus-signer}"
GATEWAY_ROLE="${GATEWAY_ROLE:-nautilus-mcp-gateway}"
K8S_AUTH="${K8S_AUTH:-true}"

log() { printf '%s setup: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
need() { eval "v=\${$1:-}"; [ -n "$v" ] || die "$1 is required"; }

command -v bao >/dev/null 2>&1 || die "the bao CLI is required"

ensure_token() {
  if [ -z "${BAO_TOKEN:-}" ]; then
    printf 'OpenBao admin token (input hidden): ' >&2
    stty -echo 2>/dev/null || true
    read -r BAO_TOKEN
    stty echo 2>/dev/null || true
    printf '\n' >&2
    export BAO_TOKEN
  fi
  bao token lookup >/dev/null 2>&1 || die "the admin token is not valid"
  if bao status 2>/dev/null | grep -q 'Sealed *true'; then die "OpenBao is sealed"; fi
}

render() { # render <policy.hcl> -> stdout
  sed -e "s|__SECP_MOUNT__|${SECP_MOUNT}|g" \
      -e "s|__KV_MOUNT__|${KV_MOUNT}|g" \
      -e "s|__WALLET_ADDRESS__|${WALLET_ADDRESS:-__WALLET_ADDRESS__}|g" "$1"
}

mounted() { bao secrets list -format=json | grep -q "\"$1/\""; }
auth_enabled() { bao auth list -format=json | grep -q "\"$1/\""; }
# case_sensitive_alias <mount>: 0 set to true, 1 false or not reported (read succeeded),
# 2 the tune endpoint could not be read. A transient failure is retried; a denied read is not.
case_sensitive_alias() {
  n=0
  while ! tune="$(bao read -format=json "sys/auth/$1/tune" 2>&1)"; do
    n=$((n + 1))
    if [ "$n" -ge 3 ] || printf '%s' "$tune" | grep -qi 'permission denied'; then
      log "could not read sys/auth/$1/tune: $(printf '%s' "$tune" | tail -n 3)"
      return 2
    fi
    sleep 2
  done
  printf '%s' "$tune" | grep -q '"case_sensitive_alias": *true'
}
server_version() { # x.y.z of the server (not the CLI), empty if unknown
  bao status -format=json 2>/dev/null |
    sed -nE 's/^ *"version": *"v?([0-9]+[.][0-9]+[.][0-9]+).*/\1/p'
}
# OpenBao applies case_sensitive_alias from 2.6.6 in the 2.6 series and from 2.7.3 in the
# 2.7 series (GHSA-fgmw-h9wp-wc7g: affected <2.6.6 and 2.7.0 to <2.7.3). Older servers,
# 2.7.0 to 2.7.2 included, accept the field and report success, but ignore it.
CSA_MIN="OpenBao 2.6.6 or later in the 2.6 series, or 2.7.3 or later"
supports_case_sensitive_alias() {
  v="$(server_version)"
  [ -n "$v" ] || return 1
  printf '%s\n' "$v" | awk -F. '{ exit !(($1 > 2) || ($1 == 2 && $2 > 7) ||
    ($1 == 2 && $2 == 7 && $3 >= 3) || ($1 == 2 && $2 == 6 && $3 >= 6)) }'
}

cmd_base() {
  need PLUGIN_SHA256
  # Fail before changing anything if a new Kubernetes auth mount could not be created
  # case-sensitive.
  if [ "${K8S_AUTH}" = "true" ] && ! auth_enabled "${K8S_AUTH_MOUNT}" &&
    ! supports_case_sensitive_alias; then
    die "${CSA_MIN} is required to create the auth mount ${K8S_AUTH_MOUNT}/" \
      "with case-sensitive aliases (server reports version '$(server_version)')"
  fi

  log "registering plugin ${PLUGIN_NAME} ${PLUGIN_VERSION} sha256=${PLUGIN_SHA256}"
  bao plugin register -sha256="${PLUGIN_SHA256}" -version="${PLUGIN_VERSION}" \
    -command="${PLUGIN_NAME}" secret "${PLUGIN_NAME}"

  if mounted "${SECP_MOUNT}"; then
    log "secp mount exists; pinning it to ${PLUGIN_VERSION} and reloading"
    bao secrets tune -plugin-version="${PLUGIN_VERSION}" "${SECP_MOUNT}/"
    bao plugin reload -plugin="${PLUGIN_NAME}" >/dev/null
  else
    bao secrets enable -path="${SECP_MOUNT}" -plugin-version="${PLUGIN_VERSION}" \
      -description="nautilus-mcp wallet (secp256k1)" "${PLUGIN_NAME}"
  fi
  # Request/response bodies of the signing mount are HMAC'd in the audit log (default);
  # never set audit_non_hmac_* keys on this mount.

  if ! mounted "${KV_MOUNT}"; then
    bao secrets enable -path="${KV_MOUNT}" -version=2 -description="nautilus-mcp gateway secrets" kv
  fi
  # Keep history so an overwritten secret or anchor can be investigated.
  bao write "${KV_MOUNT}/config" max_versions=20 cas_required=false >/dev/null

  cmd_audit

  log "writing policy ${GATEWAY_ROLE}"
  render "${HERE}/policies/gateway.hcl" | bao policy write "${GATEWAY_ROLE}" -

  if [ "${K8S_AUTH}" != "true" ]; then
    log "base setup done (no Kubernetes auth). Next: create-account, then signer."
    return
  fi
  need K8S_NAMESPACE
  need GATEWAY_SA
  # Entity aliases of this mount are compared case-sensitively (GHSA-fgmw-h9wp-wc7g,
  # OpenBao 2.6.6+ or 2.7.3+; the server default is still false). A new mount is created
  # with it (the 2.6 CLI has no enable flag for it, hence the API call). The server
  # version is checked at the start of `base`; if the server still did not apply it, the
  # new mount is removed again, so a rerun does not find a case-insensitive mount. An
  # existing mount keeps its setting until the operator tunes it (RUNBOOK.md § 2), so it
  # is only reported.
  if ! auth_enabled "${K8S_AUTH_MOUNT}"; then
    printf '{"type":"kubernetes","config":{"case_sensitive_alias":true}}' |
      bao write "sys/auth/${K8S_AUTH_MOUNT}" - >/dev/null
    csa=0; case_sensitive_alias "${K8S_AUTH_MOUNT}" || csa=$?
    if [ "$csa" -eq 1 ]; then
      bao auth disable "${K8S_AUTH_MOUNT}/" >/dev/null ||
        die "the server ignored case_sensitive_alias on ${K8S_AUTH_MOUNT}/ and the mount" \
          "could not be removed; disable it by hand (${CSA_MIN} is required)"
      die "the server ignored case_sensitive_alias on ${K8S_AUTH_MOUNT}/; mount removed" \
        "(${CSA_MIN} is required)"
    elif [ "$csa" -ne 0 ]; then
      # Unknown, not false: the mount may be correct, so it is not removed.
      die "created ${K8S_AUTH_MOUNT}/ but could not verify case_sensitive_alias (the token" \
        "needs read on sys/auth/${K8S_AUTH_MOUNT}/tune). The mount was left in place; check" \
        "it as in deploy/openbao/RUNBOOK.md § 2 (tune it if false), then rerun"
    fi
  else
    csa=0; case_sensitive_alias "${K8S_AUTH_MOUNT}" || csa=$?
  fi
  if [ "$csa" -eq 2 ]; then
    log "WARNING: could not verify case_sensitive_alias on the existing auth mount" \
      "${K8S_AUTH_MOUNT}/ (GHSA-fgmw-h9wp-wc7g); check it as in deploy/openbao/RUNBOOK.md § 2"
  elif [ "$csa" -eq 1 ]; then
    if supports_case_sensitive_alias; then
      log "WARNING: auth mount ${K8S_AUTH_MOUNT}/ matches aliases case-insensitively" \
        "(GHSA-fgmw-h9wp-wc7g); tune it as in deploy/openbao/RUNBOOK.md § 2"
    else
      log "WARNING: auth mount ${K8S_AUTH_MOUNT}/ matches aliases case-insensitively" \
        "(GHSA-fgmw-h9wp-wc7g); upgrade to ${CSA_MIN}, then tune it as in" \
        "deploy/openbao/RUNBOOK.md § 2"
    fi
  fi
  if [ -n "${K8S_REVIEWER_JWT_FILE:-}" ]; then
    # OpenBao outside the cluster: a dedicated token-reviewer ServiceAccount token and CA.
    need K8S_CA_CERT_FILE
    bao write "auth/${K8S_AUTH_MOUNT}/config" kubernetes_host="${K8S_HOST}" \
      kubernetes_ca_cert=@"${K8S_CA_CERT_FILE}" token_reviewer_jwt=@"${K8S_REVIEWER_JWT_FILE}" >/dev/null
  else
    # OpenBao inside the cluster: it uses its own pod token for TokenReview.
    bao write "auth/${K8S_AUTH_MOUNT}/config" kubernetes_host="${K8S_HOST}" >/dev/null
  fi

  log "writing role ${GATEWAY_ROLE} (sa ${K8S_NAMESPACE}/${GATEWAY_SA})"
  bao write "auth/${K8S_AUTH_MOUNT}/role/${GATEWAY_ROLE}" \
    bound_service_account_names="${GATEWAY_SA}" \
    bound_service_account_namespaces="${K8S_NAMESPACE}" \
    audience="${TOKEN_AUDIENCE}" \
    alias_name_source=serviceaccount_name \
    token_policies="${GATEWAY_ROLE}" \
    token_no_default_policy=true \
    token_ttl=15m token_max_ttl=1h token_type=service >/dev/null

  log "base setup done. Next: create-account (key ceremony), then signer."
}

cmd_audit() {
  # OpenBao 2.x refuses to enable audit devices through the API: they are declared in the
  # server config (`audit "file" ...` / `audit "socket" ...`, see server.hcl and the Helm
  # values). This step only verifies that at least one device is active.
  devices="$(bao audit list -format=json 2>/dev/null || echo '{}')"
  if ! printf '%s' "$devices" | grep -q '"type"'; then
    die "no audit device is enabled; declare one in the server config (deploy/openbao/server.hcl)"
  fi
  bao audit list >&2
  if [ -n "${AUDIT_SOCKET_ADDRESS:-}" ] && ! printf '%s' "$devices" | grep -q '"socket"'; then
    log "WARNING: AUDIT_SOCKET_ADDRESS is set but no socket device is declared in the server config"
  fi
}

cmd_create_account() {
  # The key is generated inside the plugin (it has no import API).
  if bao list -format=json "${SECP_MOUNT}/keys" 2>/dev/null | grep -q '0x'; then
    log "keys already exist in ${SECP_MOUNT}:"
    bao list "${SECP_MOUNT}/keys" >&2
    die "refusing to create a second account; rotate with the runbook instead"
  fi
  address="$(bao write -force -field=address "${SECP_MOUNT}/keys")"
  log "generated wallet inside OpenBao"
  echo "${address}"
}

cmd_signer() {
  need WALLET_ADDRESS
  WALLET_ADDRESS="$(printf '%s' "${WALLET_ADDRESS}" | tr 'A-F' 'a-f')"
  printf '%s' "${WALLET_ADDRESS}" | grep -Eq '^0x[0-9a-f]{40}$' || die "WALLET_ADDRESS must be a 0x address"
  bao read "${SECP_MOUNT}/keys/${WALLET_ADDRESS}" >/dev/null || die "no such key in ${SECP_MOUNT}"

  log "writing policy ${SIGNER_ROLE} for ${WALLET_ADDRESS}"
  render "${HERE}/policies/signer.hcl" | bao policy write "${SIGNER_ROLE}" -
  if [ "${K8S_AUTH}" != "true" ]; then
    log "signer policy ready (no Kubernetes auth role)"
    return
  fi
  need K8S_NAMESPACE
  need SIGNER_SA

  log "writing role ${SIGNER_ROLE} (sa ${K8S_NAMESPACE}/${SIGNER_SA})"
  bao write "auth/${K8S_AUTH_MOUNT}/role/${SIGNER_ROLE}" \
    bound_service_account_names="${SIGNER_SA}" \
    bound_service_account_namespaces="${K8S_NAMESPACE}" \
    audience="${TOKEN_AUDIENCE}" \
    alias_name_source=serviceaccount_name \
    token_policies="${SIGNER_ROLE}" \
    token_no_default_policy=true \
    token_ttl=10m token_max_ttl=30m token_type=service >/dev/null
  log "signer role ready; set signer WALLET_ADDRESS=${WALLET_ADDRESS}"
}

cmd_revoke_self() {
  bao token revoke -self
  log "admin token revoked"
}

case "${1:-}" in
  base) ensure_token; cmd_base ;;
  audit) ensure_token; cmd_audit ;;
  create-account) ensure_token; cmd_create_account ;;
  signer) ensure_token; cmd_signer ;;
  revoke-self) ensure_token; cmd_revoke_self ;;
  *) sed -n '2,40p' "$0" >&2; exit 2 ;;
esac
