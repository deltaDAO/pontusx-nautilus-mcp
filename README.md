# nautilus-mcp

An [MCP](https://modelcontextprotocol.io) server that lets AI agents (Claude, or any other
MCP host) search, publish, buy and run compute on Ocean Enterprise assets through
[nautilus](https://github.com/deltaDAO/nautilus) (`@deltadao/nautilus` 2.0.0-beta.6), on
behalf of the people in an organisation.

A user connects their agent to the gateway and signs in with the organisation's Keycloak.
The agent can then read freely, but every write or payment is queued, shown to the user on
a confirmation page, and only signed after they approve it. Signing happens in a separate
signer process that holds the organisation wallet and refuses anything outside its policy.

**Setting up the local demo?** Follow the [local demo setup guide](deploy/compose/README.md) to start the gateway with a funded test wallet, Pinata and a local transaction signer.

**Contents:** [How it works](#how-it-works) · [MCP tools](#mcp-tools) ·
[Architecture](#architecture) · [Repository layout](#repository-layout) ·
[Local development](#local-development) · [Full stack with docker compose](#full-stack-with-docker-compose) ·
[Kubernetes](#kubernetes-install-against-an-existing-keycloak) · [CLI](#cli) ·
[DDO storage](#ddo-storage-ipfs-or-your-own-s3) · [Configuration](#configuration-reference) ·
[Security model](#security-model) · [CI](#supply-chain-and-ci-gate-g1)

## How it works

Main properties:

- **one shared organisation wallet**, held in OpenBao and used only by a separate,
  policy-enforcing signer;
- **sign-in through the customer's existing Keycloak** (no new realm, no experimental flags);
- **no secrets in the agent chat**: secrets are entered by humans on the gateway's own
  pages and the agent only ever sees opaque references;
- **human confirmation** of every write and spend, and an **audit trail** that names the
  Keycloak user behind every operation;
- **Nextcloud** as the data source and delivery inbox, and **Gaia-X** participant
  credentials presented from the organisation's walt.id wallet-api2, with an access key the
  organisation's admin issued on the wallet UI, only to allowlisted verifiers.

Nodes must run the native SSI module (pontusx-node: ocean-node with walt.id verifier-api2).
Nodes with a policy server (OceanProtocolEnterprise ocean-node) need nautilus 2.0.0-beta.3 and
an earlier release of this gateway.

Defaults: **OP Sepolia** (chain id 11155420, RPC `https://sepolia.optimism.io`) is the default
network, and paid operations default to **devEURAU**
(`0xD35141583f374d401fee1BFdDc35910E1D33a588`, 6 decimals) as the payment token. Free assets
need no payment token. Signed DDOs are stored on **IPFS** by default, or in the customer's own
**S3** bucket ([DDO storage](#ddo-storage-ipfs-or-your-own-s3)).

A typical write, for example publishing a file:

1. The agent calls `publish_asset` with a file from the Nextcloud publish folder.
2. The gateway checks the user's Keycloak role, validates the input, queues a job and returns
   a link to a confirmation page.
3. The user opens the link, signs in, and checks the file, hash, price, node and allow list.
4. After approval, a queue worker builds the transactions; the signer checks each one
   against its policy and signs it with the wallet key held in OpenBao.
5. The agent polls `get_job` for the result (the new asset's DID). Every step is written to
   the audit log under the user's Keycloak identity.

When a tool needs a password or API key (for example to publish from a protected URL), the
agent calls `request_secret`. The user types the value on a gateway page, and the agent only
ever gets an opaque `secretRef` back.

The full design, threat model and security gates are in the design doc
[`docs/agent-architecture.md`](docs/agent-architecture.md); a visual overview is in
[`docs/architecture.html`](docs/architecture.html).

## MCP tools

Each tool needs a Keycloak client role on `nautilus-mcp-gateway`. Map the roles to your
groups to decide who may do what. Tools marked **confirm** queue a job that a human must
approve in the browser before anything is signed or paid.

| Tool | Role | What it does |
| --- | --- | --- |
| `whoami` | `ocean:read` | The signed-in user, client, roles, network and payment token. |
| `get_job` | `ocean:read` | Status and result of a queued write (publish, purchase, compute). |
| `search_assets` | `ocean:read` | Full-text search of the ocean-node index; returns DIDs and short metadata. |
| `get_asset` | `ocean:read` | Metadata, services, prices and access rules of one asset (files are never shown). |
| `list_compute_envs` | `ocean:read` | Compute-to-Data environments of the node, with resources, fees and queue state. |
| `get_compute_status` | `ocean:read` | Status and result list of a compute job started by the organisation wallet. |
| `nextcloud_browse` | `ocean:read` | Lists the Nextcloud publish folder (metadata only). |
| `list_credentials` | `ocean:read` | What the organisation's wallet access key may present: the credentials in its scope (issuer, format and store with "Read credential list", else their ids), the wallet it acts from, its rights and expiry. |
| `verify_gaiax_participant` | `ocean:read` | Checks that the access key can present for Gaia-X gated assets and returns `ok` (no check failed), a summary and checks with status pass, fail, warn, info or skipped. With "Read credential list" an informational check compares the issuers the wallet stored with `GAIAX_TRUSTED_ISSUERS`: warn when none is trusted, info (never pass) when one is; it never decides `ok`. |
| `request_secret` | `ocean:publish` | Asks the user to enter a secret on a gateway page; returns a `secretRef`. |
| `list_secrets` | `ocean:publish` | The user's secret references with status and allowed origins (never values). |
| `publish_asset` | `ocean:publish` | **confirm.** Publishes a Nextcloud file or URL as an asset with an access or compute service, free or fixed price (fixed prices on the chain's `FixedPriceEnterprise`; buyers pay its EnterpriseFeeCollector's protocol fee on top of the rate, 1.9% for devEURAU on OP Sepolia at the time of writing). |
| `edit_asset` | `ocean:publish` | **confirm.** Changes name, description, author, license, tags or the address allow list. |
| `set_price` | `ocean:publish` | **confirm.** Changes the fixed price of a service the organisation owns. |
| `revoke_asset` | `ocean:publish` | **confirm.** Revokes an asset permanently and deletes its Nextcloud share links. |
| `access_asset` | `ocean:consume` | **confirm.** Buys an access service and delivers the file into the user's Nextcloud inbox. |
| `start_compute` | `ocean:consume` | **confirm.** Starts a Compute-to-Data job (algorithm on dataset), paying orders, fees and escrow. |
| `get_compute_result` | `ocean:consume` | **confirm.** Copies a finished job's result into the user's Nextcloud inbox. |
| `audit_query` | `ocean:admin` | Searches the hash-chained audit log by user, job, action, outcome and time. |

Agents should also load the Agent Skill in [`skill/SKILL.md`](skill/SKILL.md), which
explains how to use these tools safely (confirmations, secrets, polling).

## Architecture

```
Agent host ──OAuth 2.1 (customer Keycloak)──▶ gateway  (apps/gateway, scales, Streamable HTTP /mcp)
                                                ├─ read tools ───────────────▶ ocean-node (parallel)
                                                ├─ secret / confirm / admin pages (Keycloak login, same sub)
                                                ├─ job queue in Postgres (one signed write at a time per wallet)
                                                │    worker ─mTLS─▶ signer (apps/signer, 1 replica, tx policy)
                                                │                     └─▶ OpenBao secp256k1 plugin (sign)
                                                │    worker ─access key (DPoP)─▶ wallet UI /api/gateway ─▶ wallet-api2
                                                ├─ secrets ──────▶ OpenBao KV v2 (nautilus-secrets, KV only)
                                                ├─ Nextcloud (service account, publish folder, user inboxes)
                                                └─ audit_events (INSERT-only role, hash chain, OpenBao anchor)
```

| Component | What it does | Runs as |
| --- | --- | --- |
| `apps/gateway` | MCP endpoint, OAuth resource server, web pages, queue workers. Holds the scoped wallet access key. Chain signing stays in the signer service. | Deployment + HPA + PDB, the only Ingress |
| `apps/signer` | `/api/v1` signer (signer-server compatible). Enforces the transaction policy (contracts, selectors, value and daily caps, message templates), authorises callers by `azp`, mTLS only. | Deployment, `replicas: 1`, `strategy: Recreate`, ClusterIP |
| OpenBao | Holds the wallet key inside the secp256k1 plugin; KV v2 for the gateway's secrets. | Existing instance or the bundled official chart (HA Raft, 3 replicas) |
| Wallet UI API gateway | The organisation's wallet UI (deltaDAO/pontusx-wallet-ui) serves `/api/gateway`. It exchanges the access key for 10-minute DPoP-bound tokens and lets those reach only the account, wallet list, presentation and scoped DDO-signing routes of wallet-api2. | Run by the wallet operator, not by this chart |
| Postgres | Jobs, secret metadata, shares, the audit log. Roles `nautilus_app`, `audit_writer` (INSERT only), `audit_reader`. | External, or an optional CloudNativePG cluster |

Both apps come from **one image** (`Dockerfile`): the gateway is the default command, the
signer and the CLI are selected by arguments:

```sh
docker run IMAGE                                   # gateway
docker run IMAGE dist/apps/signer/main.js          # signer
docker run IMAGE dist/apps/gateway/cli.js migrate  # also: doctor | setup keycloak | audit verify | audit anchor
```

## Repository layout

| Path | Content |
| --- | --- |
| `apps/gateway`, `apps/signer`, `libs/*` | NestJS 12 monorepo (ESM, pnpm) |
| `libs/db/migrations` | SQL migrations (drizzle-kit) incl. roles and grants |
| `Dockerfile` | Multi-stage build, distroless Node 26 runtime, non-root, pinned digests |
| `charts/nautilus-mcp` | Helm chart (values mirror the config keys; schema; examples) |
| `deploy/openbao` | Policies, setup script, server config, plugin image, key-ceremony runbook |
| `deploy/keycloak/realm-partial.json` | Manual alternative to `cli.js setup keycloak` |
| `deploy/compose` | Development stack |
| `skill/SKILL.md` | Agent Skill: how agents use the tools safely |
| `.github/workflows/ci.yml` | Security gate G1 |

Inside `apps/gateway`:

| Path | Content |
| --- | --- |
| `core/mcp` | MCP endpoint, bearer-token auth, tool registry (role check, input check, output guard, audit) |
| `core/web` | Keycloak login and the secret, confirm and admin pages |
| `core/jobs` | Postgres job queue, worker and spend policy |
| `core/tools` | `whoami`, `get_job`, `audit_query`, `request_secret`, `list_secrets` |
| `ocean` | Asset, publish, purchase and compute tools and their job executors (nautilus) |
| `integrations/nextcloud`, `integrations/waltid`, `integrations/gaiax` | Nextcloud, walt.id and Gaia-X tools |
| `secrets`, `signer` | OpenBao KV secret store and the mTLS client for the signer |
| `cli.ts` | Operations CLI ([CLI](#cli)) |

## Local development

Requirements: Node.js 26.15.1 or later and pnpm (the version pinned in `package.json`, enabled
through corepack). Use pnpm only; the supply-chain settings in `pnpm-workspace.yaml` depend
on it. Node.js 25 and later no longer bundle corepack, so install it first, at the version
and sha512 that CI and the `Dockerfile` pin. The commands below download the tarball, check
it, and install it only if the check passes (`--ignore-scripts`: no install scripts run).
Every step is chained with `&&`, so the block stops at the first failure and pnpm never
runs after a failed check.
`shasum` ships with macOS and with Perl on Linux; on a Linux without it, use
`sha512sum -c -` instead. CI fails if the version or hash here differs from
`.github/workflows/ci.yml`.

```sh
COREPACK_VERSION=0.37.0
COREPACK_SHA512=514c0655b4f1ef3deda2b51d2625ee957ca16d4e53d4a0a95da984e6897408ea0ed7bf9bae97f6ea3cb97a166f1b42e8e2d8f6291235fdcee8424858196ad38b
corepack_dir="$(mktemp -d)" &&
  (cd "$corepack_dir" &&
    npm pack --silent "corepack@${COREPACK_VERSION}" &&
    echo "${COREPACK_SHA512}  corepack-${COREPACK_VERSION}.tgz" | shasum -a 512 -c - &&
    npm install --global --ignore-scripts "./corepack-${COREPACK_VERSION}.tgz") &&
  rm -rf "$corepack_dir" &&
  corepack enable &&
  pnpm install --frozen-lockfile &&
  pnpm typecheck &&
  pnpm build &&
  pnpm test
```

`pnpm typecheck` runs tsc and prints nothing on success, `pnpm build` compiles to `dist/`,
and `pnpm test` builds and then runs the node:test suites in `dist/`. The block has no inline
comments, so it also pastes into a zsh without `interactivecomments`.

| Script | What it does |
| --- | --- |
| `pnpm start:gateway` | Runs the built gateway (`dist/apps/gateway/main.js`) |
| `pnpm start:signer` | Runs the built signer (`dist/apps/signer/main.js`) |
| `pnpm cli <command>` | Runs the operations CLI ([CLI](#cli)) |
| `pnpm db:generate` | Generates a new migration from `libs/db/schema.ts` (drizzle-kit) |
| `pnpm db:check` | Checks that the committed migrations are consistent |

Both apps read their configuration from environment variables and refuse to start until it
is complete ([Configuration reference](#configuration-reference)). They also need Postgres,
Keycloak, OpenBao and Nextcloud, so the easiest way to run them is the compose stack below.

## Full stack with docker compose

Requirements: Docker with Compose v2, a testnet RPC URL and a testnet ocean-node URL, and
the `openbao-plugin-secp256k1` repository (key generation and digest signing only) checked
out next to this one. If it lives elsewhere, set `OPENBAO_PLUGIN_SRC` in `.env` to its path
or to a git URL pinned to a commit.

```sh
cd deploy/compose
cp .env.example .env
# Replace every REPLACE value. On Apple silicon / arm64 set OPENBAO_PLUGIN_SHA256 to the
# arm64 value listed in the file.
./init-secrets.sh            # writes ./secrets/* (git-ignored) from .env
docker compose up -d --build
docker compose ps
```

When an update changes the plugin build, `.env.example` lists a new `OPENBAO_PLUGIN_SHA256`.
Check out the `openbao-plugin-secp256k1` commit pinned in `.github/workflows/ci.yml`
(`PLUGIN_SRC`) and copy the value for your platform into your `.env` before
`docker compose up -d --build`; with the old value `openbao-plugin` refuses to install the
new binary and OpenBao does not start.

| URL | What |
| --- | --- |
| http://localhost:3000/mcp | MCP endpoint (gateway) |
| http://keycloak.localhost:8080 | Keycloak; realm `nautilus`, users `reader`, `publisher`, `consumer`, `admin` (password `KC_TEST_USER_PASSWORD`) |
| http://localhost:8081 | Nextcloud |
| http://127.0.0.1:8200 | OpenBao (dev mode, in memory) |

What the stack does for you:
- `openbao-plugin` builds `openbao-plugin-secp256k1` (our maintained fork: key generation
  and digest signing only, no import or export) offline from its vendored modules and
  installs it after checking its sha256; `openbao-setup` runs the production `deploy/openbao/setup.sh`
  (plugin registration with sha256, mounts, policies), generates the wallet key **inside**
  OpenBao, and issues two scoped tokens (gateway: KV only; signer: `sign` on one key only). The
  dev root token never reaches an app.
- `migrate` applies the migrations as the schema owner; `db-roles` sets the passwords of
  the runtime roles.
- The signer uses `KEY_BACKEND=local` with `SIGNER_LOCAL_PRIVATE_KEY` by default. To sign
  with the OpenBao key instead, set `SIGNER_KEY_BACKEND=openbao` and add
  `WALLET_ADDRESS_FILE: /run/bao/wallet-address` to the signer's environment.
- The organisation wallet is external: `PONTUSX_WALLET_URL` (an `https://` wallet UI) and the
  access key in `PONTUSX_ACCESS_KEY`, which `init-secrets.sh` writes to a file the gateway
  reads as `PONTUSX_ACCESS_KEY_FILE`.

Manual steps (once):
1. **Nextcloud service account and folders.** Group folders need the app store:
   ```sh
   docker compose exec -u www-data nextcloud php occ app:install groupfolders
   docker compose exec -u www-data -e OC_PASS="<choose one>" nextcloud php occ user:add --password-from-env ocean-publisher
   docker compose exec -u www-data nextcloud php occ group:add ocean-publishers
   docker compose exec -u www-data nextcloud php occ group:adduser ocean-publishers ocean-publisher
   docker compose exec -u www-data nextcloud php occ groupfolders:create "Data Space - Publish"   # prints the folder id
   docker compose exec -u www-data nextcloud php occ groupfolders:group <id> ocean-publishers
   docker compose exec -u www-data nextcloud php occ user:auth-tokens:add ocean-publisher        # app password
   ```
   Put the app password into `NEXTCLOUD_APP_PASSWORD` in `.env` and
   `docker compose up -d gateway`. Without the app store, create a shared folder
   "Data Space - Publish" owned by `ocean-publisher` instead.
2. **Access key.** Use a dedicated development key, never the production one: the stack keeps
   it in plain text in `.env` and `secrets/`, next to dev users and plain HTTP. An admin
   creates it on the wallet UI's Access keys page for a test organisation or test wallet
   (rights as in [Organisation wallet and access key](#organisation-wallet-and-access-key)),
   with only the test credentials you need, a short expiry and an IP allowlist with your
   machine's egress address. Put it into `PONTUSX_ACCESS_KEY` in `.env`, with
   `PONTUSX_WALLET_URL`. Run `doctor`: the `wallet (access key)` row shows the key, its wallet
   and its credentials.
3. **pontusx-node.** The stack uses the external testnet node in `OCEAN_NODE_URL`, which must
   run the native SSI module. Set `TRUSTED_VERIFIERS` to its verifier host
   (`status.ssi.verifierPublicHost` in the node's status). A commented-out local `ocean-node`
   service is in the compose file. Note that an external node cannot fetch files from the
   local Nextcloud.

Connect an agent host, e.g. Claude Code:

```sh
claude mcp add --transport http nautilus http://localhost:3000/mcp
```

and give it the skill in [`skill/SKILL.md`](skill/SKILL.md).

### Testing on OP Sepolia with an existing funded key

Use this when you already have a funded OP Sepolia key whose address has an organisation
wallet in the wallet UI, with Gaia-X credentials in it. The OpenBao plugin has no import (on purpose), so
an existing key is used with the signer's **local** key backend, which is for development
only.

1. Edit `deploy/compose/.env` yourself; never paste the key into an agent chat:
   - `SIGNER_LOCAL_PRIVATE_KEY`: the funded key. Keep `SIGNER_KEY_BACKEND` unset (`local`).
   - `CHAIN_ID=11155420` and `RPC_URL=https://sepolia.optimism.io` (the defaults), or your
     own OP Sepolia RPC.
   - `OCEAN_NODE_URL` (and `TRUSTED_NODES`): an ocean-node that indexes OP Sepolia.
   - `PONTUSX_WALLET_URL` and `PONTUSX_ACCESS_KEY`: the wallet UI and a development access key
     (see the compose manual step 2) acting from the wallet of the key's address; `TRUSTED_VERIFIERS` and `GAIAX_TRUSTED_ISSUERS` for
     the Gaia-X presentation.
   - The [DDO store](#ddo-storage-ipfs-or-your-own-s3): with IPFS, `IPFS_UPLOAD_URL`,
     `IPFS_UPLOAD_AUTHORIZATION` and `IPFS_GATEWAY_URL` (the node's own `IPFS_GATEWAY`), or the
     `S3_*` keys with `REMOTE_STORE=s3`.
   - `PAYMENT_TOKEN` empty means devEURAU. Set `MAX_PER_ORDER`, `MAX_PER_USER_DAY` and
     `MAX_PER_WALLET_DAY` in devEURAU (the example allows 5, 20 and 50).
2. The signer's own caps are in [`deploy/compose/policy.dev.json`](deploy/compose/policy.dev.json)
   (`SIGNER_POLICY_FILE`): up to 100 transactions per day, no native value, and approvals of
   up to 100 devEURAU per day. Paid compute pays through escrow; add the payee addresses of the
   compute environments you use to `escrowPayees`, otherwise the signer refuses the escrow
   transactions. An escrow authorisation must also name a payment token and stay within the
   escrow caps (see `POLICY_FILE` in the [configuration reference](#configuration-reference)).
   The signer restricts funding to the escrows accepted by the gateway and allows each
   generation's own `authorize` only. If you use Ocean's `ADDRESS_FILE`, configure it on
   both services and list any custom escrow under its generation in the signer policy.
   Without `ESCROW_ADDRESS`, nautilus funds the chain's EnterpriseEscrow (v2) and, on the
   chains it lists, also the chain's v1 escrow (on OP Sepolia the EnterpriseEscrow
   `0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02` that pontusx-node, on contracts 2.x, quotes). `.env.example` still pins
   `ESCROW_ADDRESS=0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02`: compose passes it to the
   gateway and the signer, so the wallet can fund and authorise only that escrow. Change the
   pin when the node moves to contracts 3.x; a wrong pin refuses paid compute before anything
   is spent.
3. `./init-secrets.sh && docker compose up -d --build`, then
   `docker compose run --rm gateway dist/apps/gateway/cli.js doctor`. `DDO store` must be
   green before a publish (it runs the same probe nautilus runs before minting).
4. Run `whoami` from the agent: it shows the network (OP Sepolia) and the payment token
   (devEURAU).

## Kubernetes install (against an existing Keycloak)

Prerequisites: Kubernetes ≥ 1.27 with a NetworkPolicy-enforcing CNI, cert-manager (or your
own TLS Secrets), an Ingress controller, Postgres (external or the CloudNativePG operator),
and OpenBao (existing, or the bundled chart).

**Organisation wallet and access key.** The organisation's Gaia-X credentials live in its
walt.id wallet-api2, behind the organisation's wallet UI. The cluster runs no wallet. Set
`gateway.config.PONTUSX_WALLET_URL` to the wallet UI and `gateway.secrets.PONTUSX_ACCESS_KEY`
to a Secret holding an access key, which the gateway reads as a file (§3.1a of the design doc).

### Organisation wallet and access key

An admin of the organisation creates the key on the wallet UI's **Access keys** page. A new key
has no rights; turn on only these:

- **Acts from**: the organisation wallet of the signer's address (`WALLET_ADDRESS`). The
  gateway pins that address; a key acting from another wallet is refused.
- **Present credentials**, with exactly the credentials the assets the agents buy ask for.
- **Answer requests that are not bound to a consumer address**, only when agents buy Gaia-X
  gated assets: today's nodes send Gaia-X (`jwt_vc_json`) requests without that binding. Turn
  it off once the nodes send bound requests.
- Enable both **Sign DDOs** (`sign_ddo`) and **Present as the organisation** for publish and
  edit. The organisation wallet signs as its `did:web` issuer after the chain signer supplies
  the publisher's address proof.
- Optionally **Read credential list**: `list_credentials`, `verify_gaiax_participant` and the
  admin page then show each credential's issuer, format and store as the wallet stored them,
  and the self-check compares those issuers with `GAIAX_TRUSTED_ISSUERS` (informational: the
  verifier checks the credential itself). An issuer that is not a plain DID or https URL is
  shown as "unusual issuer omitted", so free text from the wallet never reaches the agent.
  It reveals metadata only (no credential, subject or label).
  Without it they show the credential ids. The gateway reads with a separate token, so
  presenting never depends on this right.
- An **IP allowlist** with the cluster's egress addresses, and an expiry.

The wallet UI shows the key once. Store it in the Secret straight away. Before upgrading a
deployment that uses a presentation-only key, issue a replacement with the rights above. Update
the mounted Secret before rollout (for Compose, update `PONTUSX_ACCESS_KEY` in `.env` and
rerun `init-secrets.sh`). Keep the old key valid during the switch, then revoke it once
the upgraded gateway uses the replacement. The gateway names the Keycloak user of
each job (`sub`) to the wallet as `X-Access-Key-Actor`, so the key's activity on the wallet UI
shows who caused a presentation; the wallet records it as claimed, not verified. The
gateway's `/admin/credentials` page and the `list_credentials` tool show the key's scope (and,
with "Read credential list", each credential's issuer, format and store); the credentials
themselves are managed on the wallet UI.

**1. Keycloak (existing realm).** Create the three clients, four client roles and the
audience mappers, either with the CLI (temporary admin credentials, revoke them afterwards):

```sh
docker run --rm -e KEYCLOAK_ISSUER=https://id.example.com/realms/acme \
  -e PUBLIC_URL=https://mcp.example.com ... ghcr.io/deltadao/nautilus-mcp@sha256:<digest> \
  dist/apps/gateway/cli.js setup keycloak
```

or by partial import of [`deploy/keycloak/realm-partial.json`](deploy/keycloak/realm-partial.json)
(Realm settings → Action → Partial import, "Skip" existing). It creates:
`nautilus-mcp-client` (public, PKCE, for agent hosts; audience `nautilus-mcp-gateway`),
`nautilus-mcp-gateway` (confidential; web pages; owns the roles `ocean:read`,
`ocean:publish`, `ocean:consume`, `ocean:admin`) and `nautilus-signer-caller` (client
credentials; audience `nautilus-signer`). Replace `https://mcp.example.com` with your
`PUBLIC_URL`, regenerate the two client secrets, and map the roles to your groups.
(`keycloakSetup.enabled=true` runs the CLI as a pre-install hook instead.)

**2. OpenBao.** Either point at your OpenBao (`existingOpenBao.address`) or enable the
bundled chart (`openbao.enabled=true`, see
[`examples/values-bundled-openbao.yaml`](charts/nautilus-mcp/examples/values-bundled-openbao.yaml)
and the KMS seal examples). Then run the key ceremony in
[`deploy/openbao/RUNBOOK.md`](deploy/openbao/RUNBOOK.md): initialise (KMS auto-unseal or
Shamir 3-of-5), `setup.sh base`, `setup.sh create-account` (key generated inside the
plugin), `setup.sh signer`, `setup.sh revoke-self`. The roles bind to the ServiceAccounts
`<release>-signer` and `<release>-gateway` with token audience `openbao`.

**3. Secrets.** Create these Kubernetes Secrets (plain, External Secrets or Sealed
Secrets); the chart only references them and mounts them as files:

| Secret content | Values key |
| --- | --- |
| gateway and signer-caller client secrets | `gateway.secrets.KEYCLOAK_GATEWAY_CLIENT_SECRET`, `...KEYCLOAK_SIGNER_CLIENT_SECRET` |
| `openssl rand -base64 32` | `gateway.secrets.SESSION_SECRET` |
| `postgres://nautilus_app:...`, `postgres://audit_writer:...`, `postgres://audit_reader:...` (`sslmode=verify-full`) | `gateway.secrets.DATABASE_URL`, `AUDIT_DATABASE_URL`, `AUDIT_READER_DATABASE_URL` |
| schema owner URL | `migrations.databaseUrlSecret` |
| Nextcloud app password of `ocean-publisher` | `gateway.secrets.NEXTCLOUD_APP_PASSWORD` |
| IPFS upload `Authorization` value, e.g. `Bearer <jwt>` (if the uploader needs one) | `gateway.secrets.IPFS_UPLOAD_AUTHORIZATION` |
| S3 write/read keys (if `REMOTE_STORE=s3`) | `gateway.secrets.S3_*` |
| RPC URL with API key | `gateway.secrets.RPC_URL`, `signer.secrets.RPC_URL` |
| Organisation access key (`pxk_...`) from the wallet UI | `gateway.secrets.PONTUSX_ACCESS_KEY` (required) |

**4. Install.** Start from
[`examples/values-existing-openbao.yaml`](charts/nautilus-mcp/examples/values-existing-openbao.yaml):
set the image digest, `KEYCLOAK_ISSUER`, `PUBLIC_URL`, `OCEAN_NODE_URL`,
`NEXTCLOUD_URL`, `signer.config.WALLET_ADDRESS`, the NetworkPolicy peers (ingress
controller, Postgres, OpenBao), `PONTUSX_WALLET_URL`, the access key Secret and the spend limits.
The example targets OP Sepolia (`CHAIN_ID` 11155420, devEURAU) and pins `ESCROW_ADDRESS` to
the v1 EnterpriseEscrow pontusx-node quotes there (the signer gets the same pin, so the wallet
funds and authorises only that escrow); change it when the node moves to contracts 3.x.

```sh
helm upgrade --install nautilus-mcp oci://ghcr.io/deltadao/charts/nautilus-mcp \
  -n nautilus-mcp --create-namespace -f my-values.yaml
```

The migration Job runs before install/upgrade; the chart refuses to render in production
without an image digest or without TLS, and `values.schema.json` rejects secret keys in
`config` sections.

**5. Verify.**

```sh
helm test nautilus-mcp -n nautilus-mcp --logs   # cli.js doctor: OIDC, audience, Nextcloud, OpenBao, wallet access key, DDO store, node, RPC, balance
```

Then connect an agent host to `https://mcp.example.com/mcp` and sign in as a test user.

## CLI

The gateway image includes an operations CLI (`dist/apps/gateway/cli.js`, or `pnpm cli`
locally). It reads the same environment variables as the gateway.

| Command | What it does |
| --- | --- |
| `migrate` | Applies the database migrations (`MIGRATION_DATABASE_URL`, else `DATABASE_URL`). |
| `doctor` | Checks every integration (OIDC, audience, Nextcloud, OpenBao, wallet access key, DDO store, node, RPC, balance) and prints a pass/fail table. |
| `setup keycloak --out FILE` | Creates the clients, roles and audience mappers in an existing realm; client secrets go to `FILE` (mode 0600), never to stdout. |
| `audit verify` | Re-walks the audit hash chain and compares it with the OpenBao anchor, if set up. |
| `audit anchor` | Writes the chain head, write-once, to OpenBao KV `<BAO_KV_MOUNT>/audit-anchors/<seq>`. |

```sh
docker compose run --rm gateway dist/apps/gateway/cli.js doctor   # compose stack
pnpm cli doctor                                                   # local build
```

## DDO storage (IPFS or your own S3)

Every publish needs a place for the DDO. The chain signer supplies the publisher's address
proof, and the organisation SSI wallet signs the DDO as a credential. The ocean-node encrypts
the credential into an envelope that the gateway uploads to a **remote store**. On chain, `setMetaData` records only a node-encrypted
pointer to it and its sha256. The ocean-node's indexer later fetches the envelope from the
store; an asset whose envelope the node cannot fetch never appears in search.

| | IPFS (default, `REMOTE_STORE=ipfs`) | Customer S3 (`REMOTE_STORE=s3`) |
| --- | --- | --- |
| Where | A Kubo node (`.../api/v0/add`) or a pinning service (Pinata `.../pinning/pinFileToIPFS`) | The customer's own bucket: AWS S3, MinIO, Exoscale SOS, Ceph ... |
| Secrets | `IPFS_UPLOAD_AUTHORIZATION` (optional) | A write key (stays in the gateway) and a separate **read-only** key |
| How the node reads it | Through its own `IPFS_GATEWAY`, 30 s timeout | With the read key from the decrypted pointer |
| Checked before minting | `IPFS_PROBE=upload` stores a fixed few-byte probe | Probe written with the write key, read with the read key; the read key must not be able to write or delete |
| Read back before the metadata transaction | `<IPFS_GATEWAY_URL>/ipfs/<cid>` (required unless the upload URL is Kubo, or `IPFS_VERIFY=false`) | Always, with the read key |
| Removal | Unpin; IPFS has no delete, so copies may live on | Delete the object |

Things to know before choosing:
- **What is stored is ciphertext, but it lives a long time.** On IPFS the envelope is public
  and effectively permanent. Anyone who holds the node's key can decrypt every past DDO,
  including its file objects (the Nextcloud share URL and its Basic-auth password), so keep
  share expiry (`NEXTCLOUD_SHARE_DAYS`) short and revoke shares you no longer need.
- **The node must reach the store.** Set `IPFS_GATEWAY_URL` to the ocean-node's own
  `IPFS_GATEWAY`, so the read-back also proves the node can fetch the CID. Public gateways
  (`ipfs.io`, `dweb.link`) increasingly refuse server-side fetches. A bucket or Kubo node
  inside the customer's network needs an egress rule for the gateway
  (`networkPolicy.extraGatewayEgress`) and must be reachable from the node.
- **S3 read key is written on chain, forever** (node-encrypted). Scope it to `s3:GetObject`
  on the prefix. The gateway refuses the same key for read and write. Rotating or deleting the
  read key breaks re-indexing of every asset that points at it; only an edit writes a new
  pointer.
- **`doctor` runs the store check** (`DDO store` row) that nautilus runs before each publish.

## Configuration reference

Every key is an environment variable, validated at startup with one error message listing
every problem (`libs/config/schemas.ts`). Any key can also be given as `<KEY>_FILE`
pointing at a file; secrets should only be given that way. In the Helm chart, non-secret
keys go under `config` / `gateway.config` / `signer.config` and secrets under
`gateway.secrets` / `signer.secrets`. Keys marked "set by the chart" are computed.

| Key | App | Type | Default | Secret (`_FILE`) | Notes |
| --- | --- | --- | --- | --- | --- |
| `NODE_ENV` | both | development \| production \| test | `production` |  | `production` enforces mTLS, the separate audit role, OpenBao secrets and https. |
| `PORT` | both | integer | `gateway: 3000; signer: 3001` |  |  |
| `PUBLIC_URL` | gateway | https URL | **required** |  | The public base URL of the gateway; the MCP endpoint is `${PUBLIC_URL}/mcp`. |
| `LOG_LEVEL` | both | fatal \| error \| warn \| info \| debug \| trace | `info` |  |  |
| `KEYCLOAK_ISSUER` | both | https URL | **required** |  |  |
| `KEYCLOAK_GATEWAY_CLIENT_ID` | gateway | string | `nautilus-mcp-gateway` |  |  |
| `KEYCLOAK_GATEWAY_CLIENT_SECRET` | gateway | string | **required** | yes |  |
| `KEYCLOAK_MCP_ALLOWED_CLIENTS` | gateway | comma list | `nautilus-mcp-client` |  | Clients (`azp`) whose tokens may call `/mcp`; add the client id of each agent host you register. |
| `KEYCLOAK_SIGNER_CLIENT_ID` | gateway | string | `nautilus-signer-caller` |  |  |
| `KEYCLOAK_SIGNER_CLIENT_SECRET` | gateway | string | **required** | yes |  |
| `SESSION_SECRET` | gateway | string | **required** | yes | 32+ random bytes (base64) encrypting the web-page session cookie. |
| `DATABASE_URL` | gateway | postgres URL | **required** | yes |  |
| `AUDIT_DATABASE_URL` | gateway | postgres URL | **required** | yes | Connection of the INSERT-only `audit_writer` role. |
| `AUDIT_READER_DATABASE_URL` | gateway | postgres URL |  | yes | Connection of the read-only `audit_reader` role; enables audit_query. |
| `CHAIN_ID` | both | integer | `11155420` (OP Sepolia) |  |  |
| `RPC_URL` | both | https URL | `https://sepolia.optimism.io` on OP Sepolia | optional | Required for other chains. Use the secret form (`RPC_URL_FILE`) when the URL contains an API key. |
| `VERIFICATION_RPC_URL` | gateway | https URL |  | optional |  |
| `OCEAN_NODE_URL` | gateway | https URL | **required** |  |  |
| `TRUSTED_NODES` | gateway | comma list | `(empty)` |  | Nodes the gateway may publish to and present credentials for. Defaults to OCEAN_NODE_URL. |
| `REMOTE_STORE` | gateway | ipfs \| s3 | `ipfs` |  | Where the signed DDO envelope is stored ([DDO storage](#ddo-storage-ipfs-or-your-own-s3)). |
| `IPFS_UPLOAD_URL` | gateway | string |  |  | Required when `REMOTE_STORE=ipfs`. Kubo `.../api/v0/add` or a pinning service upload URL. |
| `IPFS_UPLOAD_AUTHORIZATION` | gateway | string |  | yes | Full `Authorization` header value, e.g. `Bearer <jwt>`. |
| `IPFS_GATEWAY_URL` | gateway | string |  |  | Read-back `<url>/ipfs/<cid>`; the node's own `IPFS_GATEWAY`. Required unless the upload URL is Kubo or `IPFS_VERIFY=false`. |
| `IPFS_PROBE` | gateway | upload \| none | `upload` |  | Probe upload before anything is minted. |
| `IPFS_VERIFY` | gateway | boolean | `true` |  | `false` publishes without reading the envelope back. |
| `S3_ENDPOINT` | gateway | string |  |  | Required when `REMOTE_STORE=s3` (as are the bucket and the four S3 keys). |
| `S3_NODE_ENDPOINT` | gateway | string |  |  | What the ocean-node is told, if it reaches the bucket differently. Defaults to `S3_ENDPOINT`. |
| `S3_REGION` | gateway | string |  |  | `us-east-1` when empty; the zone on Exoscale. |
| `S3_BUCKET` | gateway | string |  |  |  |
| `S3_PREFIX` | gateway | string | `ddo/` |  |  |
| `S3_FORCE_PATH_STYLE` | gateway | boolean | `false` |  | `true` for MinIO and IP or localhost endpoints. |
| `S3_NODE_FORCE_PATH_STYLE` | gateway | boolean | `false` |  | Same, for `S3_NODE_ENDPOINT`. |
| `S3_WRITE_ACCESS_KEY_ID` | gateway | string |  | yes | `s3:PutObject` and `s3:DeleteObject` under the prefix. |
| `S3_WRITE_SECRET_ACCESS_KEY` | gateway | string |  | yes |  |
| `S3_READ_ACCESS_KEY_ID` | gateway | string |  | yes | `s3:GetObject` under the prefix only; must differ from the write key. Goes into every on-chain pointer. |
| `S3_READ_SECRET_ACCESS_KEY` | gateway | string |  | yes |  |
| `SIGNER_URL` | gateway | https URL | **required** |  | Set by the chart (`https://<release>-signer...:3001`). |
| `SIGNER_TLS_CERT` | gateway | string |  |  | mTLS client certificate for gateway -> signer (PEM files). |
| `SIGNER_TLS_KEY` | gateway | string |  |  | File path. Set by the chart (cert-manager or existing Secret). |
| `SIGNER_TLS_CA` | gateway | string |  |  | File path. Set by the chart. |
| `ESCROW_ADDRESS` | gateway | 0x address | the chain's EnterpriseEscrow in Ocean's address data |  | The only escrow paid compute funds; it must be the one the node quotes. Empty: nautilus funds the chain's EnterpriseEscrow, and on the chains it lists also the chain's v1 escrow (on OP Sepolia the EnterpriseEscrow `0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02` that pontusx-node still quotes). The compose `.env.example` and the Helm examples pin that v1 contract, so the signer allows only it. Change the pin when the node moves to contracts 3.x: a wrong pin refuses paid compute before anything is spent. |
| `ESCROW_ADDRESS` | signer | 0x address | the Helm chart passes `gateway.config.ESCROW_ADDRESS` |  | Give the signer the gateway's pin: the wallet may then fund and authorise only this escrow, and the chain's other known escrows allow only `withdraw` and revoking authorisations. Empty: the gateway’s chain defaults, restricted by the signer policy. A pin that is no known escrow of the chain (contracts 3.2 or 2.10.0 address book) stops the signer at startup unless `POLICY_FILE` lists it under `escrows` (v2) or `legacyEscrows` (v1). |
| `PONTUSX_WALLET_URL` | gateway | https URL | **required** |  | The organisation's wallet UI; the gateway uses `<url>/api/gateway`. |
| `PONTUSX_ACCESS_KEY` | gateway | string | one of these two | yes | The organisation's access key (`pxk_...`). |
| `PONTUSX_ACCESS_KEY_FILE` | gateway | file path | one of these two |  | A mounted file holding the key (preferred). Passed to nautilus as a path, which reads it again after the key is refused, so a rotated key is picked up without a restart. |
| `PONTUSX_ORGANIZATION` | gateway | string |  |  | The organisation the key must belong to; checked on every token. |
| `TRUSTED_VERIFIERS` | gateway | comma list | `(empty)` |  | Hosts the wallet may present to: the request's `request_uri`, `response_uri` and a host-naming `client_id`, and the verifier host the node announces. Entries are `host`, `host:port` or a URL; the port must match, and an entry without one means the scheme's default (443 without a scheme, so `host`, `host:443` and `https://host` are the same). `host:*` allows any port. |
| `GAIAX_TRUSTED_ISSUERS` | gateway | comma list | `(empty)` |  |  |
| `GAIAX_CREDENTIAL_TYPES` | gateway | comma list | `gx:LegalPerson` |  |  |
| `NEXTCLOUD_URL` | gateway | https URL | **required** |  |  |
| `NEXTCLOUD_USER` | gateway | string | `ocean-publisher` |  |  |
| `NEXTCLOUD_APP_PASSWORD` | gateway | string | **required** | yes |  |
| `NEXTCLOUD_PUBLISH_FOLDER` | gateway | string | `Data Space - Publish` |  |  |
| `NEXTCLOUD_INBOX_FOLDER` | gateway | string | `Data Space - Inbox` |  |  |
| `NEXTCLOUD_SHARE_DAYS` | gateway | integer | `365` |  |  |
| `SECRETS_BACKEND` | gateway | openbao \| env | `openbao` |  | `env` is for development only. |
| `BAO_ADDR` | both | https URL |  |  | Required when `SECRETS_BACKEND=openbao` (gateway) or `KEY_BACKEND=openbao` (signer). Set by the chart. |
| `BAO_AUTH` | both | kubernetes \| token | `kubernetes` |  |  |
| `BAO_ROLE` | both | string | `gateway: nautilus-mcp-gateway; signer: nautilus-signer` |  |  |
| `BAO_TOKEN` | both | string |  | yes | Only with `BAO_AUTH=token` (compose development). Kubernetes uses the ServiceAccount token. |
| `BAO_KV_MOUNT` | gateway | string | `nautilus-secrets` |  |  |
| `BAO_CA_CERT` | both | string |  |  | File path of the OpenBao CA bundle. Set by the chart. |
| `PAYMENT_TOKEN` | gateway | 0x address | devEURAU on OP Sepolia (`0xD35141583f374d401fee1BFdDc35910E1D33a588`) |  | Without one, only free assets can be bought. Fixed prices are created on the chain's `FixedPriceEnterprise`, which sells only for base tokens its EnterpriseFeeCollector allows: `publish_asset` and `doctor` refuse a PAYMENT_TOKEN it does not allow. |
| `MAX_PER_ORDER` | gateway | decimal | `0` |  | Spend limits in payment-token units; checked when a job is queued and again before it runs. |
| `MAX_PER_USER_DAY` | gateway | decimal | `0` |  |  |
| `MAX_PER_WALLET_DAY` | gateway | decimal | `0` |  |  |
| `MAX_PENDING_JOBS_PER_USER` | gateway | integer | `5` |  |  |
| `JOB_DEADLINE_MINUTES` | gateway | integer | `30` |  |  |
| `DEADLINE_GRACE_SECONDS` | gateway | integer | `60` |  | Wait for an aborted job before the queue continues. |
| `DOWNLOAD_TIMEOUT_SECONDS` | gateway | integer | `600` |  | Overall timeout of a download into Nextcloud. |
| `MAX_DOWNLOAD_BYTES` | gateway | integer | `5368709120` (5 GiB) |  | Also capped by the size the asset declares. |
| `NEXTCLOUD_UPLOAD_TIMEOUT_SECONDS` | gateway | integer | `900` |  |  |
| `ALLOW_INSECURE_HTTP` | both | boolean | `false` |  | Development only; rejected in production. |
| `SIGNER_AUDIENCE` | signer | string | `nautilus-signer` |  | The audience the caller's token must carry (Audience mapper on the caller client). |
| `SIGNER_ALLOWED_CLIENTS` | signer | comma list | `nautilus-signer-caller` |  | Keycloak client ids allowed to call the signer (matched against `azp`). |
| `KEY_BACKEND` | signer | openbao \| local | `openbao` |  | `local` is refused in production and not accepted by the Helm chart. |
| `BAO_SECP_MOUNT` | signer | string | `secp` |  |  |
| `WALLET_ADDRESS` | signer | 0x address |  |  | The wallet address held by the plugin. |
| `LOCAL_PRIVATE_KEY` | signer | string |  | yes | Development only: a raw private key for KEY_BACKEND=local. |
| `POLICY_FILE` | signer | string |  |  | JSON file with the transaction policy (fields in `TxPolicyConfig`, [`libs/tx-policy/policy.ts`](libs/tx-policy/policy.ts)); unknown fields stop the signer. Contracts default to the Ocean address book; caps default to zero. Escrows by generation: `escrows` (v2), `legacyEscrows` (v1), `retiredEscrows` (only `withdraw` and revoking authorisations; includes all known escrows outside the effective funding allowlist, so funds left there can be withdrawn). Every escrow `authorize` needs a token in `paymentTokens`, a payee in `escrowPayees`, and limits within `escrowMaxLockedAmount` (per token; default the token's `maxTokenApprovalPerDay`), `escrowMaxLockSeconds` (default 8 days), `escrowMaxLockCounts` (default 20) and, on v2, an expiry within `escrowMaxExpirySeconds` from now (default 9 days). Expiry 0 (never) is allowed unless `escrowRequireExpiry` is true, because nautilus 2.0.0-beta.4 authorises a new payee without expiry. Revoking (all limits 0) is always allowed. Deposits must be in `paymentTokens`. |
| `TLS_CERT` | signer | string |  |  | File path of the signer server certificate. Set by the chart. |
| `TLS_KEY` | signer | string |  |  | File path. Set by the chart. |
| `TLS_CLIENT_CA` | signer | string |  |  | CA that issued the gateway's client certificate; enables mandatory mTLS. |
| `RECEIPT_TIMEOUT_SECONDS` | signer | integer | `180` |  |  |

## Security model

**The agent never reads a secret.** Secrets are entered by a human on the gateway's
secret page (URL-mode elicitation, Keycloak login as the same user), stored in OpenBao KV,
and resolved only inside the queue worker, after checking owner and allowed destination
origins. Tool results, errors, job results and logs pass through an output guard. Writes
need human confirmation on the confirm page; spend limits are checked when queued and again
before running.

**Which layer enforces what:**

| Control | Enforced by | What it stops |
| --- | --- | --- |
| Only the signer can sign | OpenBao policies: `signer.hcl` (`keys/<address>/sign` on one key; key generation, listing, other keys, KV denied) and `gateway.hcl` (KV only, every `secp/` path denied); separate Kubernetes auth roles bound to separate ServiceAccounts | A compromised gateway calling OpenBao to sign or export the key |
| Only the gateway reaches the signer | NetworkPolicy (ingress from gateway pods only) **and** mTLS (client certificate) **and** Keycloak client credentials checked by `azp` + audience | Other pods or a stolen token alone |
| What the signer will sign | The signer's transaction policy (contracts, selectors, caps, message templates) | A compromised gateway signing arbitrary transactions or messages |
| Gateway → OpenBao | NetworkPolicy allows TCP 8200 (the gateway needs KV); it **cannot** filter paths, so the path restriction is the OpenBao policy. Put KV on a separate OpenBao instance to make the network layer sufficient on its own. | – |
| Gateway → wallet only with an access key, through the wallet UI's API gateway | The key's scope (one wallet, `present` for listed credentials, `sign_ddo` with organisation identity, optional IP allowlist and expiry) is enforced by wallet-api2; the API gateway lets tokens reach only the account, wallet list, presentation and scoped DDO-signing routes; the gateway itself presents only for `TRUSTED_NODES` and to `TRUSTED_VERIFIERS` | Key export, credential export or import, presenting credentials outside the key's scope |
| Default deny | NetworkPolicy for every pod of the release; egress to DNS, Postgres, OpenBao and the internet (443, private ranges excluded) only where needed | Lateral movement |
| Pod hardening | Restricted PSS settings: non-root, read-only root filesystem, `seccompProfile: RuntimeDefault`, all capabilities dropped, no ServiceAccount token except a projected OpenBao-audience token | Container escape surface |
| Audit integrity | INSERT-only DB role, append-only trigger, hash chain, anchors in OpenBao KV (no delete for the gateway) and its audit devices | Silent history changes |

OpenBao without an HSM is acceptable when hardened (KMS auto-unseal or Shamir 3-of-5,
root token revoked, key generated in the plugin, audit devices, dedicated host); the
residual risk (root on an unsealed host can read memory) is bounded by keeping the wallet a
**hot wallet** with a small balance. See the design doc and
[`deploy/openbao/RUNBOOK.md`](deploy/openbao/RUNBOOK.md) for the key ceremony, top-up,
rotation and the revocation drill for a compromised gateway.

## Supply chain and CI (gate G1)

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every pull request:
pnpm install with the supply-chain settings (and a check that they are not weakened),
typecheck, build, test, `drizzle-kit check`, `pnpm audit`, OSV scan of the lockfile,
Semgrep, gitleaks over the full history, a pinned-digest policy, `helm lint` and
`helm template` of every example, kube-linter, `docker compose config`, the image build
with a Trivy vulnerability scan, a Trivy **license** scan against the allowlist (MIT,
Apache-2.0, BSD-2/3, ISC, 0BSD, MPL-2.0; GPL, AGPL, LGPL, SSPL, BUSL fail), a CycloneDX
SBOM, and a reproducibility check of the OpenBao plugin build.

`pnpm-workspace.yaml` enforces a 3-day `minimumReleaseAge`, `trustPolicy: no-downgrade`,
`strictDepBuilds` and `blockExoticSubdeps`. Use pnpm only.

## Licensing

nautilus-mcp is proprietary. Third-party components and their licenses are listed in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md), generated by
`node scripts/third-party-notices.mjs`. No code from enterprise-market or policy-server
(GPL-3.0 with the OEC restriction) or from signer-server (license unclear) is included;
those components are used over the network only, if at all.
