# OpenBao runbook: key ceremony, top-up, rotation, revocation

This runbook covers the organisation wallet held in OpenBao by the secp256k1 plugin. It
is part of security gate **G3**: run the key ceremony and the revocation drill once
before go-live, and record who took part.

Roles used below:

| Role | Who | Holds |
| --- | --- | --- |
| **Operator** | platform engineer running the ceremony | a short-lived admin token, revoked at the end |
| **Custodians** (5) | separate people, ideally from different teams | one Shamir unseal share each (Shamir mode only) |
| **Witness** | security officer | the ceremony log |
| **Treasurer** | finance | the treasury wallet (hardware wallet or multisig, never in OpenBao) |

Files: `policies/signer.hcl`, `policies/gateway.hcl`, `setup.sh`, `server.hcl`,
`plugin/Dockerfile`.

---

## 0. Before the ceremony

1. **Build the plugin image** from a reviewed commit of `openbao-plugin-secp256k1` (our
   maintained fork) and record the sha256 it prints:
   ```sh
   docker buildx build --platform linux/amd64 \
     --build-context plugin-src=https://github.com/deltaDAO/openbao-plugin-secp256k1.git#ef86895573860695f41da36241ea98035e3bf8f1 \
     -t <registry>/nautilus-mcp-openbao-plugin:<commit> deploy/openbao/plugin
   docker run --rm --entrypoint cat <registry>/nautilus-mcp-openbao-plugin:<commit> /plugin/secpsign.sha256
   ```
   The build is reproducible (pinned Go image, `-trimpath`, empty build id), so a second
   person rebuilds it and must get the same sha256. Push the image, sign it with cosign,
   and pin it by digest in the Helm values (`openbao.server.extraInitContainers[0].image`)
   together with `EXPECTED_SHA256`.
2. **Decide the seal** (gate G0, signed off by the customer):
   - **KMS auto-unseal** (AWS KMS, GCP Cloud KMS, Azure Key Vault): preferred without an
     HSM. Use the example values in `charts/nautilus-mcp/examples/openbao-seal-*.yaml`. The
     KMS key must allow only the OpenBao workload identity to `Encrypt`/`Decrypt`, and
     deleting it must need a second person.
   - **Shamir 3-of-5**: five custodians, each with their own PGP key.
3. Check the hardening checklist:
   - [ ] TLS on every listener, `tls_min_version = "tls13"`.
   - [ ] `ui = false`, no public Service/Ingress/LoadBalancer for OpenBao.
   - [ ] mlock on (VM) or swap off on the nodes (Kubernetes).
   - [ ] Encrypted disks for the Raft PVCs/volumes.
   - [ ] Audit devices declared in the server config (file on the audit PVC, socket to
         the SIEM); audit storage PVC enabled.
   - [ ] NetworkPolicies of the chart enabled (`networkPolicy.enabled: true`).
   - [ ] Dedicated nodes (taints/affinity) or a dedicated VM for the signing instance.

## 1. Initialise (never write the result to disk)

### KMS auto-unseal

```sh
bao operator init -recovery-shares=5 -recovery-threshold=3 \
  -recovery-pgp-keys="c1.asc,c2.asc,c3.asc,c4.asc,c5.asc" \
  -root-token-pgp-key="operator.asc"
```

Recovery shares are needed only for a few operations (e.g. `generate-root`). They are
PGP-encrypted to the custodians and are handed out on the screen, not saved.

### Shamir 3-of-5

```sh
bao operator init -key-shares=5 -key-threshold=3 \
  -pgp-keys="c1.asc,c2.asc,c3.asc,c4.asc,c5.asc" \
  -root-token-pgp-key="operator.asc"
```

Each custodian receives only their own encrypted share, decrypts it on their own device,
and stores it offline (sealed envelope in a safe, or a password manager vault only they
can open). Three custodians unseal each node after a restart:

```sh
bao operator unseal   # run three times, by three different custodians
```

Never put unseal keys or the root token on a shared volume, in a Kubernetes Secret, in a
CI variable or in a script. (The reference dev setup in `signer-server/docker-compose/vault`
does exactly that; this runbook replaces it.)

## 2. Configure, then revoke the root token

The root token is decrypted by the operator only for this step.

```sh
export BAO_ADDR=https://... BAO_CACERT=...
export BAO_TOKEN=<root token>          # in the shell only, never on disk

# A time-limited admin token for the rest of the ceremony, then drop the root token.
bao policy write ceremony-admin - <<'EOF'
path "*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }
EOF
export BAO_TOKEN="$(bao token create -policy=ceremony-admin -ttl=2h -orphan -field=token)"
bao token revoke "<root token>"        # the root token no longer exists

export PLUGIN_SHA256=<from step 0> K8S_NAMESPACE=nautilus-mcp \
       SIGNER_SA=<release>-signer GATEWAY_SA=<release>-gateway \
       AUDIT_SOCKET_ADDRESS=siem-collector.logging:9090
deploy/openbao/setup.sh base
```

`setup.sh base` registers the plugin **with its sha256** (OpenBao re-checks it at every
plugin start), mounts `secp` and the KV v2 mount `nautilus-secrets`, verifies that the
audit devices are active, writes the gateway policy and enables Kubernetes auth. OpenBao
2.x refuses to enable audit devices through the API: they are declared in the server
config (`audit "file"` / `audit "socket"` stanzas in `server.hcl` or the Helm values).

### Upgrading the bundled OpenBao (`updateStrategyType: OnDelete`)

`helm upgrade` changes the StatefulSet but restarts no pod. Replace the pods one by one,
standbys first and the active node last, and wait after each pod until it is unsealed and
back in the Raft cluster before deleting the next.

The chart derives the OpenBao names from the release: `<release>-openbao`, or the release
name alone if it already contains `openbao`, or `openbao.fullnameOverride` if set. Look the
StatefulSet up through the `-active` Service's labels instead of typing the name, and stop
if the lookup does not print exactly one Service. `bao operator raft autopilot state` at
the end runs on the workstation against the active node: port-forward the `-active`
Service and set `BAO_ADDR`, `BAO_CACERT` and a short-lived admin `BAO_TOKEN` (section 2)
in this shell first:

```sh
NS=<namespace> RELEASE=<helm release name>
BAO_ACTIVE_SVC="$(kubectl -n "$NS" get svc -o name \
  -l app.kubernetes.io/name=openbao,app.kubernetes.io/instance="$RELEASE",openbao-active=true)"
echo "$BAO_ACTIVE_SVC"
BAO_STS="${BAO_ACTIVE_SVC#service/}"; BAO_STS="${BAO_STS%-active}"
kubectl -n "$NS" get statefulset "$BAO_STS"
# In a second terminal (NS and BAO_ACTIVE_SVC are not set there: set them again, or
# substitute the namespace and the Service echoed above):
#   kubectl -n "$NS" port-forward "$BAO_ACTIVE_SVC" 8200:8200
export BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=<CA of the OpenBao listener>
export BAO_TOKEN=<short-lived admin token, as in section 2>   # in the shell only
for i in 0 1 2; do   # HA Mode of each pod: standby or active
  kubectl -n "$NS" exec "$BAO_STS-$i" -- bao status | grep -E 'HA Mode|Version'
done
POD="$BAO_STS-<standby>"
OLD_UID="$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.metadata.uid}')"
kubectl -n "$NS" delete pod "$POD" --wait=true
# The StatefulSet controller creates the replacement shortly after the deletion returns;
# `kubectl wait` fails with NotFound until it exists, so wait (up to 5 min) for a pod with
# a new UID first. On timeout the function fails and the chain below stops there.
replacement_up() {
  n=0
  until uid="$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.metadata.uid}' 2>/dev/null)" &&
    [ -n "$uid" ] && [ "$uid" != "$OLD_UID" ]; do
    n=$((n + 1)); [ "$n" -lt 150 ] || { echo "no replacement for $POD after 5 min" >&2; return 1; }
    sleep 2
  done
  echo "replacement $POD has UID $uid (old: $OLD_UID)"
}
replacement_up &&
  kubectl -n "$NS" wait --for=jsonpath='{.status.phase}'=Running pod/"$POD" --timeout=5m &&
  echo "$POD is Running: unseal it"
```

With Shamir seals, three custodians run `bao operator unseal` in the new pod (with KMS it
unseals automatically).

Run only after the first block printed `Running` and the pod is unsealed. `bao status`
then shows Sealed false and Version 2.6.6; autopilot (admin token) shows Healthy true and
every server a voter and healthy.

```sh
kubectl -n "$NS" wait --for=condition=Ready pod/"$POD" --timeout=5m &&
  kubectl -n "$NS" exec "$POD" -- bao status &&
  bao operator raft autopilot state
```

If `replacement_up` or a wait fails, the rollout step ends there: do not unseal, do not
delete another pod. Find out why the StatefulSet has not recreated or started the pod
(`kubectl -n "$NS" describe statefulset "$BAO_STS"`, `kubectl -n "$NS" get events`), then
resume with the same `replacement_up && ...` chain in the same shell (`OLD_UID` still holds
the deleted pod's UID). Go on only after it has printed the new UID and `Running`.

Repeat for the other standby, then for the active node (a standby takes over). Never
delete a pod while another one is sealed or autopilot reports it unhealthy: a three-node
cluster loses quorum with two nodes down.

### Existing installations: case-sensitive aliases on the Kubernetes auth mount

OpenBao 2.6.6 and 2.7.3 add `case_sensitive_alias` per auth mount (GHSA-fgmw-h9wp-wc7g;
2.7.0 to 2.7.2 do not have it). The default is still `false`, also for new mounts, and
upgrading does not change existing mounts. `setup.sh base` creates a new Kubernetes auth
mount with it set (and refuses to create one on a server older than 2.6.6, or on 2.7.0 to
2.7.2); on a mount created before, it only prints a warning. Tune that mount once, after
every OpenBao node runs 2.6.6 (see above), and read the setting back. Use the same
`K8S_AUTH_MOUNT` as for `setup.sh` (default `kubernetes`):

```sh
M="${K8S_AUTH_MOUNT:-kubernetes}"
bao read -format=json "sys/auth/$M/tune" | grep case_sensitive_alias   # nothing or false: not case-sensitive
bao auth tune -case-sensitive-alias=true "$M/"
# A CLI older than 2.6.6, or 2.7.0 to 2.7.2, has no flag for it:
#   bao write "sys/auth/$M/tune" case_sensitive_alias=true
bao read -format=json "sys/auth/$M/tune" | grep case_sensitive_alias   # "case_sensitive_alias": true
```

A server older than 2.6.6, or on 2.7.0 to 2.7.2, answers the tune with `Success!` but does
not apply it, so the read-back is the check.

The roles use `alias_name_source=serviceaccount_name`, so the aliases are
`<namespace>/<serviceaccount>`. Kubernetes only allows lowercase names, so no alias
differs from another only by case and tuning this mount changes no login. Check the other
auth mounts of the same OpenBao (`bao auth list`) as well, and follow the upstream guide
(https://openbao.org/docs/guides/case-sensitive-alias/) before tuning a mount whose alias
names may contain upper case (cert, OIDC, LDAP, userpass).

## 3. Generate the wallet key inside OpenBao

```sh
WALLET_ADDRESS="$(deploy/openbao/setup.sh create-account)"
echo "$WALLET_ADDRESS"
```

- The key is generated by the plugin. **Never** pass `privateKey` (import): a key that
  existed outside OpenBao must be treated as compromised.
- Only the address leaves OpenBao. The witness records it in the ceremony log.
- `setup.sh create-account` refuses to run when an account already exists.

Then bind the signer to that address and finish:

```sh
WALLET_ADDRESS="$WALLET_ADDRESS" deploy/openbao/setup.sh signer
deploy/openbao/setup.sh revoke-self
bao policy delete ceremony-admin       # with a new short-lived token if needed, or leave for the next ceremony
```

Set `signer.config.WALLET_ADDRESS` in the Helm values and roll out. The signer logs the
address it found at startup; compare it with the ceremony log.

### Verify the policies (negative tests, part of G2)

With a signer token (`bao write auth/kubernetes/login role=nautilus-signer jwt=@token`
from inside the signer pod's network namespace, or a test pod using the signer
ServiceAccount):

| Request | Expected |
| --- | --- |
| `bao write secp/keys/$ADDR/sign digest=0x<32 bytes>` | signature |
| `bao read secp/keys/$ADDR` | address and public key |
| `bao write -force secp/keys` | permission denied |
| `bao list secp/keys` | permission denied |
| `bao delete secp/keys/$ADDR` | permission denied |
| `bao write secp/keys/$OTHER/sign digest=...` | permission denied |
| `bao read secp/export/accounts/$ADDR` | permission denied (and no such endpoint) |
| `bao kv get nautilus-secrets/users/x` | permission denied |

With a gateway token: every `secp/...` request is denied; `nautilus-secrets/data/users/*`
works; `bao kv metadata delete nautilus-secrets/audit-anchors/x` is denied.

## 4. Fund the hot wallet (top-up)

The organisation wallet is a **hot wallet**: it holds only what the agents may spend in
a few days. The signer's transaction policy and the gateway's daily caps
(`MAX_PER_WALLET_DAY`) bound what it can lose per day; the balance bounds the rest.

1. Pick a target balance: about 3 days of expected spend plus gas, and never more than
   the customer accepted as the residual risk (design doc § Security).
2. The treasurer sends the top-up from the treasury (hardware wallet or multisig) to the
   address from the ceremony log. **Check the address on the hardware wallet screen.**
3. Record the transaction hash in the ceremony/top-up log.
4. `cli.js doctor` shows the balance; alert when it falls below one day of spend.

Never top up from a wallet whose key is in OpenBao, and never move funds back to the
treasury by signing with the hot wallet unless the transaction policy explicitly allows
that one transfer (it does not by default).

## 5. Rotation

Rotate on a schedule (e.g. yearly), when a custodian leaves (Shamir), or after any
suspicion. The old key is not deleted until the new one is proven.

1. Run a short ceremony (sections 2 and 3) to generate a **new** key. `create-account`
   refuses when one exists; for rotation, create it explicitly and record it:
   `bao write -force -field=address secp/keys`.
2. On every Ocean asset the org publishes, add the new address where it is needed
   (publisher/allow lists, datatoken minter roles). In the wallet UI, link the new address
   to an organisation wallet that holds the Gaia-X credentials, and have an admin issue an
   access key acting from that wallet (the gateway pins the signer's address). Track this
   list per customer.
3. `WALLET_ADDRESS=<new> setup.sh signer` (rewrites the policy to the new address only),
   set `signer.config.WALLET_ADDRESS`, roll out. The signer runs as a single replica with
   `strategy: Recreate`, so old and new never sign in parallel.
4. Move the remaining balance from the old address to the treasury. This needs one
   explicitly allowed transfer: do it with a one-off token for the old address under the
   witness, not through the signer.
5. After a grace period, delete the old key with an admin token:
   `bao delete secp/keys/<old>` and record it.

Unseal/recovery key rotation: `bao operator rekey` (Shamir) or `bao operator rotate`
(encryption key) under the same custodian quorum; KMS key rotation follows the cloud
provider's key-rotation feature.

## 6. Revocation drill: compromised gateway

Assume an attacker controls a gateway pod (RCE or dependency compromise). They hold the
gateway's OpenBao token (KV only), the `nautilus-signer-caller` client secret, the mTLS
client key, the database credentials and the Nextcloud app password. They **cannot**
call the OpenBao signing paths (gateway policy, and the signer is the only holder of the
signing role), but they can ask the signer for policy-compliant transactions up to the
daily caps.

Run this drill once before go-live (G3) and time it. Target: steps 1-3 in under 15 minutes.

1. **Stop signing** (seconds):
   ```sh
   kubectl -n nautilus-mcp scale deploy/<release>-signer --replicas=0
   ```
   If the signer itself may be compromised, also revoke its OpenBao tokens:
   ```sh
   bao write auth/kubernetes/role/nautilus-signer token_ttl=1s token_max_ttl=1s
   bao token revoke -mode=path auth/kubernetes/login   # revokes every token issued by k8s auth
   ```
2. **Cut the gateway off**:
   - Keycloak: disable the clients `nautilus-mcp-gateway` and `nautilus-signer-caller`
     and regenerate their secrets; this invalidates the signer-caller tokens.
   - OpenBao: `bao write auth/kubernetes/role/nautilus-mcp-gateway token_ttl=1s`, then
     revoke issued tokens as above; rotate the mTLS certificates
     (`cmctl renew <release>-gateway-client`, or delete the TLS Secrets).
   - Scale the gateway to 0 or apply a deny-all NetworkPolicy to it.
3. **Contain the money**: if the balance is at risk, the treasurer does **not** top up.
   If the key itself may have leaked (OpenBao host compromised, not just the gateway),
   follow rotation (section 5) immediately and treat the old address as burned.
4. **Rotate everything the gateway held**: database passwords of `nautilus_app`,
   `audit_writer`, `audit_reader` (`ALTER ROLE ... PASSWORD`), the Nextcloud app password
   of `ocean-publisher`, S3 keys, `SESSION_SECRET`; revoke all Nextcloud public shares
   created by the service account and recreate them (`revoke_asset` / rotation job);
   have an organisation admin rotate the wallet access key with the reason "may have
   leaked" (ends the old key and its tokens at once) and replace the mounted Secret.
5. **Investigate**:
   - `cli.js audit verify` (hash chain intact?) and compare the chain head with the
     latest `audit-anchors/*` entry in OpenBao and its audit-device record.
   - Correlate signer logs, OpenBao audit (by `X-Request-Id`) and on-chain transactions
     from the wallet address.
   - Keycloak events for the affected users and clients.
6. **Recover**: redeploy from a known-good, signed image digest, new secrets in place,
   scale the signer back to 1, run `helm test` (doctor), and record the drill.

## 7. Routine checks

| When | Check |
| --- | --- |
| daily | wallet balance and spend vs. caps; OpenBao audit devices healthy; seal status |
| weekly | `cli.js audit verify`; the latest anchor matches the DB chain head |
| per release | plugin sha256 unchanged (or reviewed); image digests signed; `/security-review` of the diff |
| quarterly | unseal/recovery custodians still available; restore test of Raft snapshots |
| yearly | key rotation; revocation drill |

## 8. Upgrading the plugin image

A new plugin build (another plugin commit or Go toolchain) produces a binary with a new
sha256. Nothing forces the upgrade: an OpenBao keeps running with the plugin image and
`EXPECTED_SHA256` it was installed with, also across an OpenBao upgrade. The sha256 is
checked in two places, and both must change together:

- the init container copies the binary only if it matches `EXPECTED_SHA256` from the Helm
  values (an old image with a new value, or the reverse, keeps the pod from starting);
- the plugin catalog in OpenBao's storage holds the sha256 given to `setup.sh base`, and
  OpenBao checks the binary against it every time it starts the plugin. A binary that does
  not match fails with `checksums did not match`, and the `secp` mount cannot sign until
  the catalog is updated.

Only the active node signs; standbys also load the plugin when they mount `secp/`, so
their plugin errors during the rollout below are expected.

### Operator shell for this section

Every step below runs in one shell that has the deployment's original setup environment.
`setup.sh base` in step 6 rewrites the gateway policy, the Kubernetes auth config and the
gateway role from these variables. Started without them, it rewrites the policy and then
stops with `K8S_NAMESPACE is required`; started with different values, it rebinds the
role or overwrites the auth config (for example without the token-reviewer JWT of an
OpenBao outside the cluster). Take the values
from the record of the original setup (section 2), set them first, and check them against
OpenBao before step 1.

The chart derives the OpenBao names from the release: `<release>-openbao`, or the release
name alone if it already contains `openbao`, or `openbao.fullnameOverride` if set. Look the
`-active` Service up by its labels instead of typing the name, and stop if the lookup does
not print exactly one Service (`kubectl -n <namespace> get svc` lists the rendered ones):

```sh
NS=<namespace> RELEASE=<helm release name>
BAO_ACTIVE_SVC="$(kubectl -n "$NS" get svc -o name \
  -l app.kubernetes.io/name=openbao,app.kubernetes.io/instance="$RELEASE",openbao-active=true)"
echo "$BAO_ACTIVE_SVC"
BAO_STS="${BAO_ACTIVE_SVC#service/}"; BAO_STS="${BAO_STS%-active}"
kubectl -n "$NS" get statefulset "$BAO_STS"
# Catalog operations, setup.sh and test signatures go to the active node through this
# Service (the signer uses it too). From a workstation, in a second terminal (NS and
# BAO_ACTIVE_SVC are not set there: set them again, or substitute the namespace and the
# Service echoed above):
#   kubectl -n "$NS" port-forward "$BAO_ACTIVE_SVC" 8200:8200
export BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=<CA of the OpenBao listener>
export BAO_TOKEN=<short-lived admin token, as in section 2>   # in the shell only
export PLUGIN_SHA256=<new sha256 for the node architecture>
export K8S_NAMESPACE=<namespace> SIGNER_SA=<release>-signer GATEWAY_SA=<release>-gateway
# Every other variable that was set for the original `setup.sh base`, with the same value,
# for example AUDIT_SOCKET_ADDRESS, KV_MOUNT, TOKEN_AUDIENCE, K8S_HOST, SIGNER_ROLE,
# K8S_AUTH, and K8S_REVIEWER_JWT_FILE plus K8S_CA_CERT_FILE for an OpenBao outside the
# cluster. Then fill in the defaults of setup.sh for the names used in steps 4 to 7:
export PLUGIN_NAME="${PLUGIN_NAME:-secpsign}" PLUGIN_VERSION="${PLUGIN_VERSION:-v1.0.0}" \
       SECP_MOUNT="${SECP_MOUNT:-secp}" K8S_AUTH="${K8S_AUTH:-true}" \
       K8S_AUTH_MOUNT="${K8S_AUTH_MOUNT:-kubernetes}" \
       GATEWAY_ROLE="${GATEWAY_ROLE:-nautilus-mcp-gateway}"

# Check: the catalog entry exists (old sha256) and the mount uses it; type and
# plugin_version are $PLUGIN_NAME and $PLUGIN_VERSION.
bao plugin info -version="$PLUGIN_VERSION" secret "$PLUGIN_NAME" | grep sha256
bao read -format=json "sys/mounts/$SECP_MOUNT" | grep -E '"(type|plugin_version|running_plugin_version)"'
# With Kubernetes auth (K8S_AUTH=true), the role and auth config match the variables
# above. With K8S_AUTH=false, setup.sh creates neither, so there is nothing to check.
if [ "$K8S_AUTH" = true ]; then
  bao read "auth/$K8S_AUTH_MOUNT/role/$GATEWAY_ROLE" | grep -E 'bound_service_account|audience'
  bao read "auth/$K8S_AUTH_MOUNT/config" | grep kubernetes_host
fi
```

Send catalog operations, `setup.sh base` and every test signature to the `-active`
Service until the rollout is done, never to a standby pod. From step 3 on, the replaced
standbys hold the new binary while the catalog still has the old sha256: they log
`checksums did not match` for the `$SECP_MOUNT/` mount, and a request sent straight to such
a standby can return 404 for the mount even though the active node signs. These messages
are expected until step 5. After step 4 the same happens the other way round on the old
active node if its plugin restarts.

The `-active` Service always reaches the leader, so it cannot tell which pod is a
standby, nor unseal a replaced pod: `bao status` through it reports the leader, and
`bao operator unseal` through it reaches the leader, which is already unsealed, while the
replacement stays sealed. Run status and unseal in the pod itself. In the OpenBao pods the
chart sets `BAO_ADDR=https://127.0.0.1:8200` and `BAO_CACERT`, so `bao` there talks to that
pod only:

```sh
for i in 0 1 2; do   # Sealed, and HA Mode standby or active, of each pod
  echo "$BAO_STS-$i"; kubectl -n "$NS" exec "$BAO_STS-$i" -- bao status | grep -E 'Sealed|HA Mode'
done
POD="$BAO_STS-<n>"   # the replacement pod
# Shamir: each of three custodians, typing the key at the prompt (never as an argument).
kubectl -n "$NS" exec -ti "$POD" -- bao operator unseal
```

Instead of `kubectl exec`, a custodian can forward a local port to the pod itself, not to
a Service (`kubectl -n "$NS" port-forward "pod/$POD" 8201:8200`), and run
`BAO_ADDR=https://127.0.0.1:8201 bao operator unseal` with the listener CA; the listener
certificate covers 127.0.0.1. Per-pod DNS names through the headless
`$BAO_STS-internal` Service (`$POD.$BAO_STS-internal.$NS.svc`) also reach a single pod
from inside the cluster.

### Rollout

1. Build the plugin image as in section 0, have a second person rebuild it to the same
   sha256, push it and sign it with cosign.
2. In one change of the Helm values, pin the new image digest
   (`openbao.server.extraInitContainers[0].image`) **and** the new `EXPECTED_SHA256` for
   the node architecture. `helm upgrade` restarts no OpenBao pod (`OnDelete`).
3. Replace the standbys one by one (`bao status` in each pod, as above: `HA Mode
   standby`). After deleting a pod, unseal its replacement in that pod (Shamir; KMS
   unseals by itself), wait until it is Ready and `bao operator raft autopilot state`
   (through the `-active` Service) reports every server healthy, then go on with the next
   one. Never delete a pod while another one is sealed or unhealthy.
   The standbys now hold the new binary; the active node still runs the old one, so
   signing continues.
4. Update the catalog entry that the mount uses, right before switching the active node.
   The running plugin process is not checked again, so the active node keeps signing with
   the old binary:
   ```sh
   bao plugin register -sha256="$PLUGIN_SHA256" -version="$PLUGIN_VERSION" \
     -command="$PLUGIN_NAME" secret "$PLUGIN_NAME"
   ```
   Do not run `bao plugin reload` or `setup.sh base` yet: on the old active node the
   reload would start the old binary against the new sha256 and fail. Go to step 5 without
   delay, as any plugin restart on the old active node fails until then.
5. Delete the active pod. A standby with the new binary takes over and starts the plugin
   against the new catalog entry; unseal the replacement in that pod, as in step 3, and
   wait for Raft health.
   The `-active` Service now points at the new active node (a port-forward to it has to
   be restarted).
6. In the same shell, run `setup.sh base` from this repository. With the environment
   above it registers the same entry again and reloads the plugin; the mounts, policies
   and roles stay as they are:
   ```sh
   deploy/openbao/setup.sh base
   ```
7. Check the catalog and sign a test digest with the admin token, through the `-active`
   Service:
   ```sh
   bao plugin info -version="$PLUGIN_VERSION" secret "$PLUGIN_NAME" | grep sha256   # the new sha256
   bao write -field=signature "$SECP_MOUNT/keys/<wallet address>/sign" \
     digest=0x0000000000000000000000000000000000000000000000000000000000000001
   ```

The signing gap is the leader election in step 5. Without step 4 the gap lasts from the
switch of the active node until `setup.sh base` has re-registered the plugin (the signer
gets 500/404 errors from the `secp` mount meanwhile). For compose, see the
`OPENBAO_PLUGIN_SHA256` note in `deploy/compose/.env.example`.

If an OpenBao upgrade (section 2, "Upgrading the bundled OpenBao") is pending as well, do
both in one rotation, so each pod is replaced and unsealed once instead of twice: in step
2, pin the new OpenBao image together with the new plugin image and `EXPECTED_SHA256`,
then follow steps 3 to 7. Once every pod runs the new OpenBao, tune the Kubernetes auth
mount as in section 2, "Existing installations: case-sensitive aliases".
