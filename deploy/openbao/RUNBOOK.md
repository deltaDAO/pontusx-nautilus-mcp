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
     --build-context plugin-src=https://github.com/deltaDAO/openbao-plugin-secp256k1.git#c8f24bd8d1132342dbffdcc9bc9a8a6ab947bd4a \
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
