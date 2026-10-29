# Agents on nautilus: architecture and security design

Status: draft for the G0 review (threat model sign-off), 2026-10-29.

Session tokens (walt.id, ocean-node JWT) are kept **in worker memory only**, never in Postgres, so the database holds no live credential.
Scope: letting AI agents publish and consume Ocean Enterprise assets through
`@deltadao/nautilus` 2.0.0-beta.3. The customer:

- signs users in with its existing Keycloak,
- keeps its data in Nextcloud,
- operates **one shared organisation wallet**, which signs every transaction and
  also logs in to the walt.id wallet that holds the organisation's Gaia-X
  participant credentials.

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
| walt.id web3 login | Stateless 7-day JWT; one account can hold several sessions at once. The challenge key is generated per process, so several instances need sticky sessions. | `waltid-identity/waltid-libraries/auth/waltid-ktor-authnz/.../methods/Web3.kt` |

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

What nautilus already supports:
- It presents credentials when a policy server asks, through
  `WaltIdCredentialProvider` and OpenID4VP to the walt.id verifier (called by the
  policy server).
- The identity guide documents Gaia-X `vc+jwt` credentials. **holder-binding
  must be left out** for them, because `gx:LegalPerson` uses a URL as its subject
  (`nautilus/docs/pages/docs/guides/identity.mdx:365`). The consequence is that
  the credentials behave like bearer tokens.

What walt.id offers: the wallet-api imports signed VC JWTs through
`POST /wallet-api/wallet/{id}/credentials/import`.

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
- the node JWT and the walt.id session token;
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
| Nothing secret is returned | `list_secrets` returns metadata only (id, purpose, allowed origins, created). `access_asset` delivers into Nextcloud and returns a path, never the signed URL. `list_credentials` returns type, issuer and validity, never the JWT. Share passwords, node JWTs and walt.id tokens never leave their module |
| A safety net for anything missed | **Output guard** on every tool result and error. It redacts (a) every secret value resolved or created in that process (the values are kept only in process memory, for 24 h, so they can be matched), (b) JWT/JWS patterns, (c) `Authorization`/`Bearer`/`Basic` values, (d) credentials inside URLs (`user:pass@`, `signature=`, `token=`). Each redaction is audited as an event |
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
   │                                            │    worker ─ WaltIdHttpWallet ─▶ walt.id route-allowlist proxy ─▶ walt.id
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
  - It holds **no signing credential**.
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
- **walt.id route-allowlist proxy** lets through only login, listing credential
  metadata, matching, presenting, credential import and logout.
- **DDO store** (§3.8): IPFS by default (a Kubo node or a pinning service), or the
  customer's own S3-compatible bucket. It holds the node-encrypted DDO envelopes the
  ocean-node indexes.
- **Default network**: OP Sepolia (chain id 11155420), with devEURAU
  (`0xD35141583f374d401fee1BFdDc35910E1D33a588`, 6 decimals) as the default payment token for
  paid assets. Other chains need `CHAIN_ID` and `RPC_URL`.

### 3.1a Who runs what (hosted walt.id)

The customer runs the gateway, the signer and OpenBao (key custody stays with the
customer), plus Postgres next to its own Keycloak and Nextcloud. **The vendor hosts the
walt.id wallet** that holds the organisation's Gaia-X credentials and its did:web key.

| Component | Operator | Notes |
| --- | --- | --- |
| gateway, signer, OpenBao, Postgres | customer | Helm chart `charts/nautilus-mcp`, `waltidProxy.enabled: false` |
| Keycloak, Nextcloud | customer (existing) | |
| walt.id wallet-api + route-allowlist proxy | **vendor** | Same proxy image and allowlist (`charts/nautilus-mcp/files/waltid-proxy/allowlist.conf`), run in front of the hosted wallet |

**How the gateway authenticates to the hosted wallet (signer login).** It uses the
walt.id web3 login: `GET auth/account/web3/nonce`, then the organisation wallet signs the
challenge through the signer, then `POST auth/account/web3/signed`. The account is the
organisation's address. That means:

- No shared secret or client credential exists between customer and vendor. Proof of
  control over the organisation key is the credential.
- Only the signer can produce the login. Its message policy accepts the walt.id challenge
  only in the exact form `{nonce: 32 bytes, exp ≤ 10 min}`, and every login appears in the
  signer's log with the request id.
- The vendor's walt.id serves each customer under its own address, which keeps tenants
  apart. The vendor must not allow address-based login without signature verification
  (the legacy `address` login type stays disabled).

**Consequences:**

- **The route-allowlist proxy must run on the vendor side.** A proxy in the customer's
  cluster cannot stop a compromised gateway, because the gateway could call the hosted
  wallet directly. The vendor's proxy therefore blocks key export and sign, credential
  deletion and the other routes for every web3 session.
- **The vendor is in the trusted computing base for the organisation's identity** (Gaia-X
  credentials, did:web key), not for its funds. Funds stay behind the customer's signer
  and its policy.
- **Session replay window:** walt.id does not consume the login nonce (`Web3.kt`), so a
  captured signed challenge works for up to 5 minutes. Over TLS that requires a MITM.
  The `Web3.kt` patch (single-use nonce, domain binding) should ship on the vendor's
  walt.id.
- The customer restricts gateway egress to the vendor's address range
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
| `ocean:admin` | `audit_query`, credential import page |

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

- An admin imports the GXDCH-issued credentials through the admin page:
  `gx:LegalPerson`, registration number, terms and conditions, compliance.
- Presenting:
  - Happens only when the verifier's `response_uri` host **and** the asset's node
    are on the configured allowlist, and the credential types and issuers match
    the configured selection.
  - Expiry is checked first.
  - Every presentation is audited.
- The `gaiaX` publish preset requests `gx:LegalPerson` from trusted issuers, with
  the `signature` VP policy, no `holder-binding`, and a mandatory address allow
  list.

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
1. The worker signs the DDO as a credential (EIP-191, through the signer's DDO-credential
   message template).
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
| A1 org key | funds, publishing authority, walt.id login | OpenBao plugin |
| A2 Gaia-X credentials | the organisation's legal identity in data spaces | walt.id |
| A3 did:web key | signs presentations and credentials | walt.id |
| A4 data secrets, share passwords | access to customer data | OpenBao KV, inside node-encrypted DDOs |
| A5 customer data | confidential business data | Nextcloud |
| A6 audit log | accountability | Postgres |

Actors:
- **T1** a prompt-injected agent: hostile DDO metadata, hostile Nextcloud file
  contents, hostile policy-server error text;
- **T2** an insider with a low role;
- **T3** a compromised gateway (RCE or dependency);
- **T4** a compromised MCP client or host;
- **T5** a network attacker;
- **T6** a malicious ocean-node or policy server (chosen by the publisher of an
  asset);
- **T7** a cloud or host operator with root on the OpenBao host.

| # | Threat | Actor → asset | Mitigation | Residual risk |
| --- | --- | --- | --- | --- |
| 1 | Agent tricked into buying assets, looping publishes or draining gas | T1 → A1 | Human confirmation of every write; caps per order, per user per day and per wallet per day, checked when queued and again before running; queue quotas; the signer's own value caps and gas budget | A user approves a malicious confirmation |
| 2 | Agent sends a secret to an attacker's URL | T1 → A4 | Secrets bound to owner and allowed origins; the worker refuses any other origin; publishing only to allowlisted nodes | Origins the user entered by mistake |
| 3 | Phishing for secrets through elicitation URLs | T1/T4 → A4 | The page requires a Keycloak login as the same `sub`, single-use 10-minute requests, purpose text generated by the server, strict CSP | A user typing a secret on a lookalike domain |
| 4 | Gateway compromise signs anything | T3 → A1 | **The signer is a separate pod** with policy enforcement, mTLS and a NetworkPolicy; the gateway has no Bao signing access | The attacker can still make policy-compliant purchases up to the daily cap |
| 5 | Signer token misuse | T2/T3 → A1 | Authorization by `azp`, wallet bound in signer config, mTLS, short token TTL | Theft of the client secret together with the mTLS key |
| 6 | Arbitrary message signing (permits, the walt.id login) | T3 → A1/A2 | `sign-message` only for templates (walt.id challenge, nautilus DDO credential, 32-byte ocean-node auth hash, rate-limited); no typed data. Only the signer process holds the OpenBao `signRaw` permission, and it computes every digest itself after the policy check | A template-shaped message replayed within 5 minutes |
| 7 | walt.id session abused to export the did:web key or the raw VCs | T3 → A2/A3 | Route-allowlist proxy **on the vendor side** in front of the hosted wallet; client-side `sign()` block; patch to consume each `Web3.kt` nonce once | A vendor-side misconfiguration of the proxy exposes the identity of every hosted organisation |
| 7a | Vendor-hosted wallet compromised | vendor → A2/A3 | Tenant isolation per organisation address; vendor-side audit; Gaia-X credentials can be revoked and re-issued | The vendor can present the organisation's credentials; it cannot move funds |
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
  - `govulncheck`: no reachable vulnerabilities. One unfixed x/crypto advisory and two
    x/net advisories are not reachable; bump x/net to v0.62.0 once it is 3 days old.
  - Dependencies are vendored and the build runs without network, reproducibly (amd64
    `9708affc…`, arm64 `6ae622b1…`).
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
- Escrow `authorize` only to configured payees (`escrowPayees`, the providers of trusted compute nodes).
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
| M4: raw VCs readable through the walt.id proxy (`GET …/credentials` returns `document`), and `usePresentationRequest` bodies are not checked by the proxy | Hosted walt.id: the proxy runs on the vendor side | The gateway lists only metadata and checks verifiers. Against a compromised gateway: none | Vendor-side proxy strips `document`/`parsedDocument` and enforces the verifier allowlist per tenant (small filtering service instead of plain nginx) |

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
| d | Does a Gaia-X `vc+jwt` present end to end through policy-server and the walt.id verifier? |
| e | Does the secp256k1 plugin run on pinned OpenBao 2.6.x with KMS auto-unseal? **Partly answered:** `openbao-plugin-secp256k1` runs on OpenBao 2.6.4 (dev seal, compose); KMS auto-unseal not yet tested. |
| f | Do the MCP SDK v2 Tasks extension and URL elicitation work inside NestJS 12? **Partly answered:** SDK 2.4 has no Tasks support (fallback: `get_job` polling); URL elicitation is supported (`UrlElicitationRequiredError`, `ElicitRequestURLParams`). |
