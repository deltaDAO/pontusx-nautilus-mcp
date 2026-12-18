# Agents on nautilus: architecture and security design

Status: draft for the G0 review (threat model sign-off), 2026-10-29.

Session tokens (wallet access tokens, ocean-node JWT) are kept **in worker memory only**, never in Postgres, so the database holds no live credential.
Scope: letting AI agents publish and consume Ocean Enterprise assets through
`@deltadao/nautilus` 2.0.0-beta.6, against nodes with the native SSI module (pontusx-node:
ocean-node with walt.id verifier-api2). The customer:

- signs users in with its existing Keycloak,
- keeps its data in Nextcloud,
- operates **one shared organisation wallet**, which signs every transaction, and an
  **access key** for the organisation's walt.id wallet-api2, which holds the
  organisation's Gaia-X participant credentials.

The proof of concept is this repository.

---

## 1. Findings

### 1.1 Is MCP the right interface?

Yes, as a **remote MCP server** with an Agent Skill on top for workflow know-how.
The current MCP specification is **2026-07-28**
([changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)).
It gives the project:

| Need | MCP feature |
| --- | --- |
| Users sign in with Keycloak; the server knows who is calling | OAuth 2.1 authorization with RFC 9728 Protected Resource Metadata and RFC 8707 audience binding ([spec](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)). Keycloak has an official [MCP authorization-server guide](https://www.keycloak.org/securing-apps/mcp-authz-server). |
| Secrets must not go through the LLM | **URL-mode elicitation**: the spec requires it for passwords, API keys and tokens. The user enters the secret on a page the server hosts, so the secret never reaches the client or the model ([spec](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation)). |
| Transactions take minutes (signer waits up to 180 s, then the indexer) | The **Tasks** extension `io.modelcontextprotocol/tasks` ([overview](https://modelcontextprotocol.io/extensions/tasks/overview)). The TypeScript SDK v2.4 does not implement it yet, so the PoC returns a job id and the agent polls `get_job`. Tasks can replace this once the SDK supports it. |
| Human approval of spending | Form-mode elicitation, plus the server's own confirmation page. |
| Many agent hosts (Claude, IDEs, internal agents) | One Streamable HTTP endpoint serves them all. |

The 2026-07-28 revision is **stateless**: there is no `initialize` handshake and no
session id. That suits a horizontally scaled gateway.

How the alternatives compare:

- **Agent Skills** (SKILL.md) work well for teaching workflows. They have no
  auth discovery and no secret channel.
- **A2A** is for delegating to other agents, not for calling tools.
- **Plain REST plus a CLI** works only for coding agents with a shell.

The PoC ships a `SKILL.md` alongside the server.

Keycloak caveats:
- Its support for MCP 2025-06-18 and later is marked **experimental**.
- CIMD and resource indicators sit behind feature flags.

The design therefore relies only on non-experimental pieces:
- a pre-registered public client with PKCE for agent hosts;
- an Audience protocol mapper instead of the `resource` parameter;
- client credentials for service-to-service calls.

### 1.2 The concurrency problem with one shared wallet

| Layer | Behaviour | Source |
| --- | --- | --- |
| ocean-node | One strictly increasing nonce per address, checked by read-then-write without a lock. Parallel signed requests from one address can fail. Rate limits apply per IP or peer. | `ocean-node/src/components/core/utils/nonceHandler.ts` |
| nautilus beta.3 | Its nonce guard covers one process only. Remote signers are treated as "wallet-managed" (no nonce is set). Per-NFT lock, escrow lock, and `serializeSigned` per address. | `nautilus/src/utils/nonceGuard.ts:351`, `nautilus/src/node/OceanNodeClient.ts` |
| nautilus known limitations | Parallel buys of the same service from one key revert. Only one download URL at a time per consumer and node. A second `access()` within 2 blocks pays again. | `nautilus/docs/pages/docs/known-limitations.mdx` |
| signer-server | An in-memory queue and nonce cache per `chainId:address`; only a single instance is safe. Waits up to 180 s for the receipt. | `signer-server/src/signer/signer.service.ts:194` |
| wallet access keys | An organisation admin issues a key (`pxk_`) on the wallet UI. nautilus exchanges it at `<wallet UI>/api/gateway` for 10-minute DPoP-bound tokens (`pxt_`), one DPoP key per process, so replicas need no shared state (up to the key's `maxLiveTokens`, default 20). | `nautilus/src/identity/waltid/accessKey.ts`, `pontusx-wallet-ui/docs/access-keys.md` |

**Conclusion:** use a durable queue in Postgres that runs **one signed write at a
time per wallet**, enforced by a Postgres advisory lock so it also holds across
gateway replicas. Reads run in parallel. Purchases carry an idempotency key, and
the next `access()` of the same service waits 2 blocks.

### 1.3 Secrets

nautilus encrypts the whole `files` object through the node in the service's
`serviceEndpoint`, URL `headers` included, before anything reaches the DDO
(`nautilus/src/Nautilus/Asset/Service/NautilusService.ts:158`). Plain text
publishing is impossible (`encrypt: false` throws). So a secret only has to be
readable inside the gateway worker, at the moment of publishing.

**The operator of that node can decrypt it.** That is why publishing is
restricted to nodes the organisation runs.

### 1.4 Nextcloud

ocean-node has no WebDAV storage type. It supports url, ipfs, arweave, s3, ftp
and node persistent storage (`ocean-node/src/@types/fileObject.ts`). A **URL file
with an `Authorization` header** can, however, fetch a Nextcloud public-share
WebDAV URL. The OCS Share API creates password-protected public links
(`shareType=3`, `password`, `expireDate`).

Nextcloud ships an official MCP server (Context Agent). It authenticates with
per-user app passwords and is meant for Nextcloud's own assistant. It is not
needed here.

### 1.5 Gaia-X participant credentials

What nautilus supports (2.0.0-beta.6):
- It opens an SSI session at the node (`ssiInitiate`) for every service gated by an
  `SSIpolicyV2` entry and presents through `WalletApi2CredentialProvider` (OpenID4VP 1.0,
  DCQL) from walt.id wallet-api2, with an access key (`withAccessKey`). Nodes with a policy
  server are not supported any more.
- The identity guide documents Gaia-X `vc+jwt` credentials. **holder-binding
  must be left out** for them, because `gx:LegalPerson` uses a URL as its subject
  (`nautilus/docs/pages/docs/guides/identity.mdx:365`). The consequence is that
  the credentials behave like bearer tokens.

Credentials are imported and managed on the organisation's wallet UI. An access key cannot
import or export credential documents: it reads its own scope (`GET auth/account`: wallet,
rights, credential ids) and presents. For publication it signs DDOs with a publisher address proof. With the optional `read_credentials` right it also
lists the metadata of the credentials in its scope (`GET wallet/{walletId}/credentials`:
id, format, issuer, store, added; no subject, label or content), with a token of its own.

### 1.6 Licensing (resale)

| Component | License | Use in our product |
| --- | --- | --- |
| nautilus, ocean.js, ddo-js, ocean-node, walt.id identity, MCP TS SDK v2 | Apache-2.0 | ✅ link or ship, keeping NOTICE |
| NestJS 12, nest-commander, ethers, jose, openid-client, pino, pg, drizzle-kit, zod, @nestjs/terminus | MIT | ✅ |
| drizzle-orm, drizzle-zod | Apache-2.0 | ✅ |
| OpenBao | MPL-2.0 | ✅ shipped unmodified |
| openbao-plugin-secp256k1 (our fork of pelipas/vault-plugin-secp256k1 ← Kaleido ethsign) | Apache-2.0; Go deps MIT/BSD/ISC/Apache-2.0/MPL-2.0 (unmodified) | ✅ we maintain it; LICENSE + NOTICE shipped, modifications marked |
| **signer-server** | `package.json` says Apache-2.0; **no LICENSE file**, copyright holder unclear | ⚠️ the PoC signer is written fresh against the same HTTP API. Get a written license confirmation before porting any code |
| **policy-server**, **enterprise-market** | GPLv3 limited to OEC e.V. smart contracts, commercial license otherwise | ❌ do not copy or bundle. Talk to the policy server only over the network |

The customer may need its own OEC commercial license to use Ocean Enterprise
contracts. That needs legal review at G3.

---

## 2. Guiding principle: the agent never reads a secret

No secret may reach the agent, through any channel: tool results, errors, job
results, audit queries or resources. A secret here means:

- passwords, API keys and access tokens;
- Nextcloud share passwords;
- the node JWT, the wallet access key and its access tokens;
- signed download URLs (they work as bearer links);
- raw credential JWTs, including the Gaia-X VCs;
- private keys.

The agent only ever handles **opaque references** (`secretRef`, job ids, DIDs,
Nextcloud paths).

Each rule and how it is enforced:

| Rule | Enforcement |
| --- | --- |
| Secrets are entered by a human, outside the agent | URL-mode elicitation to the gateway's secret page. No tool takes a secret value as an argument: tool input schemas reject fields that look like secrets, and `headers` values must be `{ secretRef }` |
| Secrets are resolved only where they are used | `SecretResolver` runs only in the queue worker, right before nautilus encrypts the file object through the node |
| Nothing secret is returned | `list_secrets` returns metadata only (id, purpose, allowed origins, created). `access_asset` delivers into Nextcloud and returns a path, never the signed URL. `list_credentials` returns the credentials in the access key's scope as ids, or with `read_credentials` as wallet-api2's metadata (id, format, issuer, store, added; no subject or label), never a credential. Share passwords, node JWTs, the access key and its tokens never leave their module (nautilus holds the key and the tokens) |
| A safety net for anything missed | **Output guard** on every tool result and error. It redacts (a) every secret value resolved or created in that process (the values are kept only in process memory, for 24 h, so they can be matched; credentials from the configuration, such as an inline `PONTUSX_ACCESS_KEY`, for the life of the process), (b) JWT/JWS patterns, (c) `Authorization`/`Bearer`/`DPoP`/`Basic` values and wallet access keys and tokens (`pxk_`, `pxt_`, also inside a word and base64-encoded), (d) credentials inside URLs (`user:pass@`, `signature=`, `token=`). Each redaction is audited as an event |
| Logs and the audit trail never hold secrets | pino redaction paths plus the same guard on audit args; nautilus's redacting logger; `NAUTILUS_DEBUG` off |
| Tested | The G2 suite plants canary secrets and fails if any tool result, error, job result, audit query or log line contains one |

## 3. Architecture

```
Agent host ──OAuth 2.1 (customer Keycloak)──▶ gateway (NestJS 12, MCP Streamable HTTP)
   │                                            ├─ read tools ───────────────▶ ocean-node (parallel)
   │                                            ├─ confirm / secret / admin pages (Keycloak login, same sub)
   │                                            ├─ jobs (Postgres, SKIP LOCKED + advisory lock per wallet)
   │                                            │    worker ─ Nautilus.create(SignerClient)
   │                                            │           ─mTLS─▶ signer (separate pod, tx policy) ─▶ OpenBao secp256k1
   │                                            │    worker ─ WalletApi2CredentialProvider (access key, DPoP) ─▶ wallet UI /api/gateway ─▶ wallet-api2
   │                                            ├─ secrets ─▶ OpenBao KV v2 (separate mount) | env
   │                                            ├─ Nextcloud (service account, publish group folder)
   │                                            ├─ DDO store: IPFS (default) | customer S3 ◀── ocean-node indexer fetches
   │                                            └─ audit_events (INSERT-only role, hash chain)
```

### 3.1 Components

- **gateway** (`apps/gateway`):
  - The MCP endpoint at `/mcp`, the protected-resource metadata, the web pages,
    and the queue workers.
  - Scales horizontally.
  - It holds the scoped wallet access key. The chain signer holds the OpenBao signing credential.
- **signer** (`apps/signer`):
  - A small HTTP API (`/api/v1`, compatible with signer-server).
  - It enforces the **transaction policy**: allowlisted contracts and function
    selectors, value caps per transaction and per day, a daily gas budget, and
    message templates.
  - It is the only component holding OpenBao signing access.
  - It runs as **a single replica** and owns the wallet's nonces.
- **Postgres** stores jobs, the audit log, sessions, secret metadata and
  idempotency keys. Access goes through Drizzle ORM, with SQL migrations
  generated by drizzle-kit and checked into the repository.
- **OpenBao**:
  - It signs inside the secp256k1 plugin and stores secrets in KV v2 on a
    separate mount.
  - It unseals through a cloud KMS, or with Shamir key shares held offline.
- **The organisation's wallet** (walt.id wallet-api2 behind the wallet UI, deltaDAO/pontusx-wallet-ui)
  is reached only through the wallet UI's API gateway, which lets an access token call
  its account, the wallet list, presentation handles and the DDO signing route according to token scope.
- **DDO store** (§3.8): IPFS by default (a Kubo node or a pinning service), or the
  customer's own S3-compatible bucket. It holds the node-encrypted DDO envelopes the
  ocean-node indexes.
- **Default network**: OP Sepolia (chain id 11155420), with devEURAU
  (`0xD35141583f374d401fee1BFdDc35910E1D33a588`, 6 decimals) as the default payment token for
  paid assets. Other chains need `CHAIN_ID` and `RPC_URL`.

### 3.1a Who runs what (organisation wallet)

The customer runs the gateway, the signer and OpenBao (key custody stays with the
customer), plus Postgres next to its own Keycloak and Nextcloud. **The wallet operator runs
the wallet UI and walt.id wallet-api2** that hold the organisation's Gaia-X credentials and
its did:web key.

| Component | Operator | Notes |
| --- | --- | --- |
| gateway, signer, OpenBao, Postgres | customer | Helm chart `charts/nautilus-mcp` |
| Keycloak, Nextcloud | customer (existing) | |
| wallet UI (API gateway) + wallet-api2 | wallet operator | The API gateway (`/api/gateway`) is the only route the access key and its tokens reach |

**How the gateway authenticates to the wallet (access key).** An admin of the
organisation issues an access key on the wallet UI's Access keys page: acting from the
organisation wallet of the signer's address, with **Sign DDOs** (`sign_ddo`) and
**Present as the organisation** for its `did:web` issuer. Enable **Present credentials** for
the credentials the agents need (plus "answer unbound requests" for today's Gaia-X sessions),
optionally enable “Read credential list”, and set an IP allowlist and an expiry. The key is mounted into the gateway as a file. nautilus
exchanges it for 10-minute access tokens bound by DPoP to a key that exists only in the
worker's memory, renews them, and reads the file again when the key is refused, so a
rotated key needs no restart. Before rollout, replace a presentation-only key in the mounted
Secret with a new key carrying both signing grants. Revoke the old key after the upgraded
gateway uses the replacement.

- The key is a bearer secret held by the customer. Its scope bounds what a leaked key can do:
  present the listed credentials and sign DDOs with a publisher address proof, from the
  allowlisted IPs, until it expires or an admin revokes it (effective within a minute).
  It cannot import, list or export credentials, or move funds.
- The signer no longer signs any wallet login: its message policy has no walt.id template.
- The gateway pins the key to the organisation wallet's address, and names the Keycloak
  `sub` of each job as `X-Access-Key-Actor`, which the wallet records (unverified) in the
  key's activity.

**Consequences:**

- **The wallet operator is in the trusted computing base for the organisation's identity**
  (Gaia-X credentials, did:web key), not for its funds. Funds stay behind the customer's
  signer and its policy.
- The route restriction is the wallet UI's API gateway and wallet-api2's scope checks, on the
  wallet operator's side. A compromised gateway can present the key's credentials to any
  verifier that signs its requests; the gateway's own `TRUSTED_VERIFIERS` check does not hold
  against a compromised gateway. The key's credential scope and IP allowlist do.
- The customer may restrict gateway egress to the wallet UI's address range
  (`networkPolicy.externalEgress.cidrs`).

### 3.2 Identity and authorization

Keycloak clients, created by `nautilus-mcp setup keycloak` in the **existing**
realm:

| Client | Type | Purpose |
| --- | --- | --- |
| `nautilus-mcp-client` | public + PKCE | Agent hosts (Claude Code, Claude Desktop, IDEs) |
| `nautilus-mcp-gateway` | confidential | Web-page login, and the audience of MCP tokens |
| `nautilus-signer-caller` | confidential, client credentials | gateway → signer |

Client roles on `nautilus-mcp-gateway` map to tool scopes:

| Role | Tools |
| --- | --- |
| `ocean:read` | `whoami`, `search_assets`, `get_asset`, `list_compute_envs`, `get_compute_status`, `nextcloud_browse`, `list_credentials`, `verify_gaiax_participant`, `get_job` |
| `ocean:publish` | `publish_asset`, `edit_asset`, `set_price`, `revoke_asset`, `request_secret`, `list_secrets` |
| `ocean:consume` | `access_asset`, `start_compute`, `get_compute_result` |
| `ocean:admin` | `audit_query`, access key scope page (`/admin/credentials`) |

The signer authorizes **by `azp` (the calling client)**. It maps that client to a
wallet in its own configuration and never trusts a `walletId` claim in the token.

### 3.3 Operations

```
tool call ─▶ guard (aud/iss/azp + role) ─▶ audit interceptor (redacted args)
          ─▶ read tool: answered directly
          ─▶ write tool: validate ─▶ spend precheck ─▶ create job (status: awaiting_confirmation)
                                   ─▶ return job id + confirmation URL (URL elicitation)
human opens confirm page (Keycloak login, same sub) ─▶ approve ─▶ job queued
worker claims job (SKIP LOCKED, advisory lock per wallet) ─▶ spend re-check ─▶ nautilus ─▶ signer
          ─▶ result stored, audit event with tx hashes, opId, credential ids
agent polls get_job / tasks/get
```

### 3.4 Secrets

The secret flow:
1. `request_secret(purpose)` creates a single-use request: random 256-bit id,
   10-minute expiry, bound to the caller's `sub`. It returns a URL for URL-mode
   elicitation.
2. The secret page logs the user in with Keycloak. It rejects any `sub` other
   than the requester's, and shows only purpose text the server generated.
3. The human enters the value and **its allowed destination origins**.
4. The value goes to OpenBao KV at `secret/data/nautilus-mcp/<owner>/<id>`. With
   the env resolver, it is only referenced by name.
5. The agent receives an opaque `secretRef`.
6. `publish_asset` accepts `headers: { Authorization: { secretRef } }`. The worker
   resolves it only after checking the owner and that the file URL's origin is
   in the allowed list.

The page sends a strict CSP, `Referrer-Policy: no-referrer`, `frame-ancestors 'none'`
and a CSRF token, and loads no third-party JavaScript.

### 3.5 Nextcloud

- **Publish:**
  - Allowed only from the "Data Space – Publish" group folder, through the
    `ocean-publisher` service account.
  - The gateway hashes the file (sha256), creates a public share with a random
    password and an expiry, and stores the password in OpenBao.
  - It publishes a URL file pointing at `/public.php/dav/files/<token>/` with
    Basic auth. The hash goes into the asset's additional information.
- **Revoke:** delete the share and rotate the password.
- **Deliver:** downloads and compute results go to a per-user inbox folder, with
  sanitized names and no overwrites. Download URLs never reach the agent.

### 3.6 Gaia-X

- An admin imports the GXDCH-issued credentials on the wallet UI (`gx:LegalPerson`,
  registration number, terms and conditions, compliance) and adds the ones agents may
  present to the access key's scope.
- Presenting:
  - Happens only when the asset's node is on `TRUSTED_NODES`, and the request's
    `request_uri`, the verifier host the node announces and the `response_uri` are on
    `TRUSTED_VERIFIERS`, host and port (an entry without port means 443; `host:*` allows
    any port). A request that repeats a parameter is refused. nautilus also checks the
    request against the node's announced verifier, its DCQL queries and `transaction_data`.
  - Only credentials in the key's scope can be presented. nautilus's default choice picks
    the first match that satisfies each requirement, after the gateway ranks the matches:
    valid now before expired or not yet valid, then issuers on `GAIAX_TRUSTED_ISSUERS`
    before others. Nothing is dropped; the verifier checks expiry and issuer.
  - Every presentation and refusal is audited with the credential ids and the verifier. The
    attempt is audited (`requested`) before the wallet submits; if that write fails, the
    wallet declines and nothing is sent. The outcome (`succeeded`, `failed`, `denied`)
    follows.
- The `gaiaX` publish preset writes an `SSIpolicyV2` entry: each `GAIAX_CREDENTIAL_TYPES`
  type as a `jwt_vc_json` DCQL query with `allowed_issuer` = `GAIAX_TRUSTED_ISSUERS`, the
  VC policies `signature`, `expiration`, `not_before`, no consumer binding, and a mandatory
  address allow list.

### 3.7 Audit

`audit_events` records:
- `seq`, `ts`, `kc_sub`, `username`, `azp`, `tool`, and the redacted args;
- `job_id`, nautilus `opId`, `did`, `tx_hashes`, `credential_ids`, `verifier`;
- `outcome`, `prev_hash`, `hash`.

The gateway writes with a database role that has **only INSERT**. `hash` is
`sha256(prev_hash || canonical_json(row))`. `nautilus-mcp audit verify` re-walks
the chain. The signer logs the same `X-Request-Id`, and every hour the chain head
is written to the OpenBao audit log (and can go to WORM storage or a SIEM).

---

### 3.8 DDO storage

This was missing from the first version of this design, although every publish needs it.
In nautilus v2:
1. The chain signer supplies an EIP-191 address proof. The worker asks the organisation SSI
   wallet to sign the DDO as a credential with its `did:web` assertion key.
2. The ocean-node encrypts it (ECIES) into an envelope.
3. The envelope goes to the **remote store**.
4. On chain, `setMetaData` (flag `0x02`) records only a node-encrypted pointer to the
   envelope and its sha256.
5. The ocean-node indexer decrypts the pointer and fetches the envelope from the store. If it
   cannot, the asset never appears in search.

| | IPFS (default) | Customer S3 (alternative) |
| --- | --- | --- |
| Store | Kubo `/api/v0/add` or a pinning service (Pinata `pinFileToIPFS`) | The customer's bucket (AWS S3, MinIO, Exoscale SOS, Ceph) |
| Node read path | Its own `IPFS_GATEWAY`, 30 s timeout | The read-only key in the decrypted pointer |
| Pre-mint check (nautilus `check()`, also `doctor`) | Probe upload | Write probe, read with the read key, and confirm the read key can neither write nor delete |
| Read-back before the metadata transaction | `IPFS_GATEWAY_URL/ipfs/<cid>`, or Kubo `cat` | Always, with the read key |
| Secrets | Upload `Authorization` header (`IPFS_UPLOAD_AUTHORIZATION`, output-guarded) | Write key (gateway only) and read key (on chain, node-encrypted) |
| Removal | Unpin only; copies may persist | Delete the object |

Decision: IPFS by default, because it needs nothing from the customer beyond an upload
endpoint, and the customer's own S3 as the alternative when it wants the envelopes in its own
infrastructure. Both are selected by `REMOTE_STORE` and are checked by `doctor` with the same
probe nautilus runs before the first transaction of a publish, so a broken store fails before
an NFT is minted.

Risks:
- **Long-lived ciphertext.** IPFS envelopes are public and effectively permanent. Whoever
  holds the node's key can decrypt every past DDO, including its file objects: the
  Nextcloud share URL and its Basic-auth password (threat 9). Mitigations: org-run nodes only,
  short share expiry (`NEXTCLOUD_SHARE_DAYS`), and revoking shares when an asset is retired.
- **Reachability.** Public gateways increasingly refuse server-side fetches, so
  `IPFS_GATEWAY_URL` should be the node's own `IPFS_GATEWAY`; the read-back then also proves
  the node can fetch the CID. A store inside the customer's network needs gateway egress and
  must be reachable from the node.
- **S3 read key on chain.** It is written into every pointer, node-encrypted, forever. It must
  be `s3:GetObject`-only on the prefix (the config refuses a shared read/write key, and
  `check()` refuses a writable read key). Rotating it breaks re-indexing of existing assets
  until they are edited.
- **Upload credential.** The IPFS `Authorization` value and the S3 write secret are registered
  with the output guard, like every other secret, and never reach a tool result.

## 4. Threat model (STRIDE + OWASP LLM / MCP)

Assets:

| Asset | Value | Where it lives |
| --- | --- | --- |
| A1 org key | funds, publishing authority | OpenBao plugin |
| A2 Gaia-X credentials | the organisation's legal identity in data spaces | walt.id wallet-api2 |
| A3 did:web key | signs presentations and credentials | walt.id wallet-api2 |
| A3a wallet access key | presenting scoped credentials and signing address-approved DDOs | Kubernetes Secret, gateway memory |
| A4 data secrets, share passwords | access to customer data | OpenBao KV, inside node-encrypted DDOs |
| A5 customer data | confidential business data | Nextcloud |
| A6 audit log | accountability | Postgres |

Actors:
- **T1** a prompt-injected agent: hostile DDO metadata, hostile Nextcloud file
  contents, hostile node or verifier error text;
- **T2** an insider with a low role;
- **T3** a compromised gateway (RCE or dependency);
- **T4** a compromised MCP client or host;
- **T5** a network attacker;
- **T6** a malicious ocean-node or verifier (chosen by the publisher of an
  asset);
- **T7** a cloud or host operator with root on the OpenBao host.

| # | Threat | Actor → asset | Mitigation | Residual risk |
| --- | --- | --- | --- | --- |
| 1 | Agent tricked into buying assets, looping publishes or draining gas | T1 → A1 | Human confirmation of every write; caps per order, per user per day and per wallet per day, checked when queued and again before running; queue quotas; the signer's own value caps and gas budget | A user approves a malicious confirmation |
| 2 | Agent sends a secret to an attacker's URL | T1 → A4 | Secrets bound to owner and allowed origins; the worker refuses any other origin; publishing only to allowlisted nodes | Origins the user entered by mistake |
| 3 | Phishing for secrets through elicitation URLs | T1/T4 → A4 | The page requires a Keycloak login as the same `sub`, single-use 10-minute requests, purpose text generated by the server, strict CSP | A user typing a secret on a lookalike domain |
| 4 | Gateway compromise signs anything | T3 → A1 | **The signer is a separate pod** with policy enforcement, mTLS and a NetworkPolicy; the gateway has no Bao signing access | The attacker can still make policy-compliant purchases up to the daily cap |
| 5 | Signer token misuse | T2/T3 → A1 | Authorization by `azp`, wallet bound in signer config, mTLS, short token TTL | Theft of the client secret together with the mTLS key |
| 6 | Arbitrary message signing (permits, logins) | T3 → A1 | `sign-message` only for templates (nautilus DDO address proof, DDO credential, 32-byte ocean-node auth hash, rate-limited); no typed data and no wallet login. Only the signer process holds the OpenBao `signRaw` permission, and it computes every digest itself after the policy check | A template-shaped message replayed within 5 minutes |
| 7 | Access key abused to export the did:web key or the raw VCs | T3 → A2/A3/A3a | The wallet UI's API gateway and wallet-api2 give an access token access to its account, wallet list, presentation and DDO signing routes according to token scope; the key has `present` for listed credentials and `sign_ddo` with organisation identity, an IP allowlist and an expiry; tokens are DPoP-bound to a key in worker memory | A compromised gateway presents the key's credentials to a verifier of its choice and can submit address-approved DDOs until the key is revoked |
| 7a | Wallet operator compromised | operator → A2/A3 | Organisation isolation in wallet-api2; per-key activity and audit; Gaia-X credentials can be revoked and re-issued | The operator can present the organisation's credentials; it cannot move funds |
| 8 | Gaia-X credentials harvested by a rogue verifier | T6 → A2 | Allowlist of verifiers and nodes before presenting; audit; holder-bound credentials requested from issuers | Gaia-X `vc+jwt` cannot be holder-bound today |
| 9 | Node operator decrypts share passwords | T6 → A4/A5 | Publish only to org-run nodes; share expiry and rotation; revoke deletes the share | Ciphertext on chain and in the DDO store (IPFS: public and permanent) stays; a node key leak exposes old passwords |
| 9a | DDO store unreachable, altered or abused | T5/T6 → availability, A4 | Pre-mint `check()` and read-back with hash check before `setMetaData` (§3.8); separate read-only S3 key; upload credential output-guarded | An IPFS pin or bucket that is removed later makes assets fail to re-index |
| 10 | Data swapped after purchase | T2 → A5 | sha256 in the DDO; the publish folder is writable only by the service account and publishers | – |
| 11 | Audit tampering | T2/T3 → A6 | INSERT-only role, hash chain, anchor in the Bao audit log, SIEM export | A DB superuser can still rewrite rows; the anchor detects it |
| 12 | Key extraction from OpenBao memory | T7 → A1 | KMS auto-unseal, dedicated or confidential VM, mlock, encrypted disk, audit devices, **hot-wallet balance kept small** | **Without an HSM, root on an unsealed host can extract the key** |
| 13 | Token passthrough or audience confusion | T4/T5 → all | Gateway checks `aud`, `iss`, `azp`; it never forwards the user's token; the signer uses its own client credentials | – |
| 14 | DoS on the single-writer queue | T2 → availability | Per-user quotas, max pending jobs, job deadlines, circuit breaker on a stuck nonce | One slow transaction delays others by up to 180 s |
| 15 | Supply chain (plugin, npm) | – → A1 | Pinned digests, forked and reviewed plugin with checksum, SBOM, OSV/Trivy, license allowlist | – |

### Key custody decision: software custody with our own plugin

The customer has no cloud KMS and no HSM. OpenBao's Transit engine does not support
secp256k1 (openbao/openbao#2618, closed as won't fix), and no existing secp256k1 plugin was
both maintained and trustworthy (2026-10 survey: pelipas, Kaleido ethsign, n0pav, MaximFischuk,
LayerZero's OpenBao fork, immutability, Brahma). We therefore maintain
**`openbao-plugin-secp256k1`**, a hardened fork of pelipas/vault-plugin-secp256k1 (Apache-2.0,
originally Kaleido's ethsign):

- **API:** `keys` (generate inside OpenBao, list), `keys/<address>` (read, delete),
  `keys/<address>/sign` (32-byte digest only). There is **no import and no export** in the
  code, not only denied by policy. Even a root token cannot import (verified live) and gets
  404 for the old export and transaction-sign paths.
- **Dependencies:** signing uses decred `secp256k1/v4` (RFC 6979, low-S); go-ethereum, btcd
  and the TRON SDK are gone. The plugin is built on the OpenBao SDK 2.6.x.
- **Supply chain:**
  - `govulncheck` (Go 1.26.12): no vulnerabilities. go-jose v4.1.6
    (deltaDAO/openbao-plugin-secp256k1#1) and x/net v0.64.0 with x/crypto v0.60.0 clear the
    HIGH findings Trivy reported and the x/crypto `openpgp` advisory (GO-2026-5932).
  - Dependencies are vendored and the build runs without network, reproducibly (amd64
    `072175ae…`, arm64 `1c27b9e5…`).
- **Licenses:** all 51 linked modules are MIT, BSD, ISC, Apache-2.0 or MPL-2.0 (unmodified).
  We ship LICENSE, NOTICE (Kaleido attribution), the modifications are marked in each file
  and in the CHANGELOG, and THIRD_PARTY_NOTICES lists every module.
- **Verified live** (compose): the key is generated inside OpenBao, the signer signs
  through it, and the signer token's 9 allow/deny checks pass.

An HSM (e.g. Nitrokey NetHSM or YubiHSM 2, both with secp256k1) remains the upgrade path:
the signer only needs "sign this digest", so it is one new `KeyBackend`.

### Is OpenBao secure enough without an HSM?

**Yes, when hardened, with one residual risk the customer must accept.**

What protects the key:
- OpenBao encrypts storage with AES-256-GCM.
- The secp256k1 plugin signs inside OpenBao, so the key never leaves it.

What an HSM would add: protection of the key **in memory**, and tamper
resistance. Without one, root on the unsealed OpenBao host can read the key.

Compensating controls:
- KMS auto-unseal, or Shamir 3-of-5 with shares held offline by different people.
- The root token revoked after setup.
- Kubernetes auth for the signer, with a policy allowing only `sign` on its own key (`keys/<address>/sign`). Our plugin has no import or export API at all; generation, listing and deletion are explicitly denied.
- Escrow `authorize` only to configured payees (`escrowPayees`, the providers of trusted compute nodes), in a payment token, within caps on locked amount, lock time, lock count and (v2) expiry, and only with the escrow generation's own selector. Funding is limited to the gateway’s escrow allowlist and to the configured pin when set. Other known escrows allow only `withdraw` and revoking.
- The key generated inside the plugin.
- A dedicated, hardened host.
- Audit devices.
- Above all, a **hot wallet** holding a small balance, topped up from a separate
  treasury, behind the signer's policy and daily caps.

---

### Open findings from the code review (2026-10-29)

An independent review of the PoC found no Critical issues. These were fixed:
- `/mcp` accepts only tokens obtained by `KEYCLOAK_MCP_ALLOWED_CLIENTS` (`azp`).
- Escrow `authorize` is limited to `escrowPayees`.
- DDO credential signing is limited to the exact nautilus claim shape.
- The OpenBao client never follows redirects.
- Audit anchors are write-once per sequence number.
- Web sessions last 1 h.
- The `same-origin` referrer policy (form POSTs keep a valid `Origin`).
- Compute results are tied to the user who started the job.

Fee, spend-accounting and download-limit fixes (H1, M2, M3) are tracked in the code
history. Two findings need work outside this repository:

| Finding | Why it cannot be closed here | Mitigation now | Fix |
| --- | --- | --- | --- |
| M5: the signer signs any 32-byte value as EIP-191 (`ocean-node-auth`) | ocean.js and nautilus pass only `keccak256(address+nonce+command)` to `signMessage`, so the signer cannot check the preimage | Rate limit (120/min) and audit. **The hot wallet must not be an owner or co-signer of any Safe or contract that accepts `eth_sign`-style signatures** | nautilus (deltaDAO) passes the structured node request to a signer hook, so the signer recomputes the hash with a command allowlist |
| M4 (closed by access keys): raw VCs were readable through the legacy walt.id session | – | An access token cannot read credential documents | – |

## 5. Security gates

| Gate | When | Contents |
| --- | --- | --- |
| G0 | before coding | This threat model is reviewed and signed off with the customer; the custody decision (KMS or Shamir) is made |
| G1 | every PR (CI) | pnpm with a 3-day `minimumReleaseAge`, `trustPolicy: no-downgrade`, `blockExoticSubdeps`, `strictDepBuilds` (exceptions pinned per version, with a reason, in `pnpm-workspace.yaml`); Semgrep/CodeQL, `pnpm audit`/OSV, Trivy (images and licenses), gitleaks, SBOM, pinned digests, license allowlist, `drizzle-kit check`, `helm lint`, kube-linter |
| G2 | before the PoC demo | Prompt-injection suite, signer negative tests, replay tests, NetworkPolicy tests |
| G3 | before go-live | External pen test (pages and OAuth), OpenBao hardening checklist, key ceremony, revocation drill, legal review of the OEC terms, Drizzle on 1.0 GA |
| ongoing | every release | `/security-review` of the diff, plus a human reviewer for signer and secret-page changes |

## 6. Open spikes

| Spike | Question |
| --- | --- |
| a | Can ocean-node fetch a password-protected Nextcloud public share using a URL file with only an `Authorization` header? |
| b | Does Keycloak 26.x with a pre-registered public client work with Claude Code as the MCP client? |
| c | Can nautilus use a node JWT instead of signing every request? (`Nautilus.create` always builds its node client from the signer.) |
| d | Does a Gaia-X `vc+jwt` present end to end through pontusx-node and verifier-api2 with an access key? nautilus 2.0.0-beta.4 verified a Gaia-X L1 asset with wallet-api2; the gateway path is not yet tested end to end. |
| e | Does the secp256k1 plugin run on pinned OpenBao 2.6.x with KMS auto-unseal? **Partly answered:** `openbao-plugin-secp256k1` runs on OpenBao 2.6.6 (dev seal, compose); KMS auto-unseal not yet tested. |
| f | Do the MCP SDK v2 Tasks extension and URL elicitation work inside NestJS 12? **Partly answered:** SDK 2.4 has no Tasks support (fallback: `get_job` polling); URL elicitation is supported (`UrlElicitationRequiredError`, `ElicitRequestURLParams`). |
