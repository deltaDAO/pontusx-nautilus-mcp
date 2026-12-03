# Set up the local Pontus-X MCP demo

This guide starts the HTTP MCP gateway on your own machine and connects it to OP Sepolia. Your funded development key signs blockchain transactions. Your organisation’s SSI wallet signs asset descriptions (DDOs) and presents credentials. OpenBao stores gateway secrets. The included Compose override runs this combination without a separate OpenBao signing-plugin checkout. Pinata handles IPFS uploads.

## 1. Prepare the checkout and Docker

Clone the project and run the commands below from `deploy/compose`. Use a revision that contains both this guide and `compose.demo.yaml`. For an existing checkout, keep your current `.env`.

```sh
git clone https://github.com/deltaDAO/pontusx-nautilus-mcp.git
cd pontusx-nautilus-mcp/deploy/compose
test -f .env || (umask 077 && cp .env.example .env)
```

Start Docker Desktop, or run `colima start` and `export DOCKER_CONTEXT=colima` on a Mac using Colima. Use Compose v2 with support for `!reset`. Define this helper in the terminal you will use for the remaining commands. If your installation provides `docker-compose` as a standalone command, substitute it for `docker compose` in the helper.

```sh
dc() { docker compose -f docker-compose.yml -f compose.demo.yaml "$@"; }
docker info >/dev/null
dc version
```

## 2. Configure your credentials and endpoints

Edit `.env` locally. Its values are sourced by a shell as well as Compose. Quote values containing spaces, including the Pinata authorization header. Keep the file and generated `secrets/` directory private.

| Setting | What to provide |
| --- | --- |
| `SIGNER_KEY_BACKEND`, `SIGNER_LOCAL_PRIVATE_KEY` | Use `local` and a development key used only for this demo, never one that holds real funds. Fund its address with OP Sepolia test ETH for gas and devEURAU for the priced download. |
| `PONTUSX_WALLET_URL`, `PONTUSX_ACCESS_KEY` | Use the wallet URL below and an organisation access key scoped to that same blockchain address. Ask the wallet admin to enable **Sign DDOs** and **Present as the organisation** (both needed to publish and edit), plus **Present credentials** for only the demo participant credentials. Allow unbound presentations only if the node requests them. |
| `CHAIN_ID`, `RPC_URL` | Use `11155420` and an OP Sepolia RPC endpoint. The example includes a public endpoint. |
| `OCEAN_NODE_URL`, `TRUSTED_NODES` | Set both to the same trusted Ocean node. The demo used `https://node.cloud.delta-dao.com`. |
| `TRUSTED_VERIFIERS`, `GAIAX_TRUSTED_ISSUERS` | The demo used `verifier.cloud.delta-dao.com` and `did:web:www.delta-dao.com:registry:v2`. Confirm the verifier against the node’s reported SSI verifier host and check issuer trust with the registry. |
| `REMOTE_STORE`, `IPFS_UPLOAD_URL` | Set `ipfs` and `https://api.pinata.cloud/pinning/pinFileToIPFS`. Use a Pinata token allowed to upload to this endpoint. |
| `IPFS_UPLOAD_AUTHORIZATION`, `IPFS_GATEWAY_URL` | Set the first to `'Bearer YOUR_PINATA_JWT'` and the second to your gateway origin, e.g. `https://YOUR-GATEWAY.mypinata.cloud`. The node must also be able to retrieve the pinned content. |
| Local service secrets | Replace the remaining `REPLACE` values for Postgres, Keycloak, OpenBao and Nextcloud. Generate distinct hex passwords with `openssl rand -hex 32` and the session secret with `openssl rand -base64 32`. Preserve the database URL expressions. Set the Nextcloud app password in step 3. |

The wallet administrator creates the key under **Access keys**. If the wallet reports `wallet_not_in_scope`, compare the funded signer’s public address with the key’s **Acts from** wallet. [Demo wallet](https://wallet.cloud.delta-dao.com) · [Gaia-X trusted issuer registry](https://www.delta-dao.com/registry/v2/api/trusted-issuers)

## 3. Start Nextcloud and prepare delivery

```sh
./init-secrets.sh
dc up -d nextcloud
```

1. Open [local Nextcloud](http://localhost:8081) and sign in with `NEXTCLOUD_ADMIN_USER` and `NEXTCLOUD_ADMIN_PASSWORD`. Create the user `ocean-publisher` and give it a local password.
2. Sign in as `ocean-publisher`. Under **Files**, create the folders `Data Space - Publish` and `Data Space - Inbox` at the top level. Under **Personal settings → Security**, create an app password and put it in `NEXTCLOUD_APP_PASSWORD` in `.env`.
3. Run the following from the same directory. The explicit build creates the image shared by the gateway, signer and migrations. Starting the named services skips the plugin build.

```sh
./init-secrets.sh
dc build migrate
dc up -d gateway nextcloud
dc ps -a
```

On later code updates, run `dc build migrate` followed by `dc up -d --force-recreate --no-deps signer gateway` once the dependencies are running. After changing a secret in `.env`, regenerate its mounted file with `./init-secrets.sh` and recreate the affected service.

## 4. Verify the gateway and connect your agent

```sh
curl -fsS http://localhost:3000/healthz
curl -fsS http://localhost:3000/readyz
dc exec gateway /nodejs/bin/node dist/apps/gateway/cli.js doctor
```

The first two requests should return `ok` and `ready`. Review the doctor rows for the wallet, signer, node, Nextcloud, RPC and DDO store. A healthy HTTP process alone cannot verify those credentials. If startup fails, inspect `dc logs --tail=80 gateway signer openbao-setup migrate`.

Configure your MCP client for **Streamable HTTP** at `http://localhost:3000/mcp`. Use OAuth authorization code with PKCE and public client ID `nautilus-mcp-client`. The development realm is `http://keycloak.localhost:8080/realms/nautilus`. Sign in as realm user `admin` with `KC_TEST_USER_PASSWORD`. Use this same identity in the browser for approval links. Nextcloud uses its own login.

Ask the agent to **list its authenticated MCP tools**, run `whoami`, `verify_gaiax_participant` and `list_compute_envs`, and inspect the `publish_asset` schema. Confirm it exposes `verifiedAccess`, `copyrightHolder`, `participantCredentialUrl`, `trustedAlgorithmDids` and `licenseName`, and that `edit_asset` exposes `licenseDocumentUrl` and `licenseDocumentDetails`. If fields are missing, check the checkout, rebuild the shared image, recreate the signer and gateway, then reconnect the MCP client.

## 5. Run the presentation

Open the [seven-step Norderstedt recipe](../../demo/norderstedt-recipe.txt). Start a new chat, attach the recipe and paste the presenter prompt from its top. The recipe also lists the presenter controls for approval pauses, retries and the final audit.

The recipe uses a public CSV so the remote compute node can fetch it. The download and compute outputs arrive under `Data Space - Inbox/admin` in the `ocean-publisher` account’s Nextcloud Files. The gateway's tools never return their contents, so when the recipe asks for a delivered file, sign in to Nextcloud as `ocean-publisher`, download the file from the path the agent gives you and attach it to the chat. Don't let the agent fetch it with `NEXTCLOUD_APP_PASSWORD`: that would copy a gateway secret into the model's context, outside the gateway's role checks, approvals and audit log. For deployment with an OpenBao-managed blockchain key, see the [full-stack instructions](../../README.md#full-stack-with-docker-compose).
