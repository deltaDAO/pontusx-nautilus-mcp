# syntax=docker/dockerfile:1.10
#
# One image, two processes:
#   gateway (default)  docker run IMAGE
#   signer             docker run IMAGE dist/apps/signer/main.js
#   CLI                docker run IMAGE dist/apps/gateway/cli.js migrate|doctor|setup keycloak|audit verify|audit anchor
#
# Base images are pinned by digest (security gate G1). To update one, look up the new
# digest with `docker buildx imagetools inspect <image>:<tag>` and change both tag and digest.

# The build image uses the same Debian release as the runtime (trixie = debian13).
ARG BUILD_IMAGE=node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818
ARG RUNTIME_IMAGE=gcr.io/distroless/nodejs26-debian13:nonroot@sha256:98f3e55809fbef854a14bbcfc7a83e70906ff818643b60ff1c997a1c9ff49ac9

# ---------------------------------------------------------------------------------------
FROM ${BUILD_IMAGE} AS build

ENV CI=true \
    COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
    PNPM_HOME=/pnpm \
    PATH=/pnpm:$PATH

WORKDIR /src

# pnpm comes from corepack, pinned to the exact version in package.json#packageManager.
# Node.js 25+ no longer bundles corepack, so it is installed first at a pinned version, from
# a tarball whose sha512 is checked before npm installs it.
# To update: change COREPACK_VERSION and COREPACK_SHA512 together, here, in
# .github/workflows/ci.yml (CI fails if they differ) and in README.md. The hex sha512 is
# the registry integrity decoded:
#   npm view corepack@<version> dist.integrity | sed 's/^sha512-//' | base64 -d | xxd -p -c 256
ARG COREPACK_VERSION=0.37.0
ARG COREPACK_SHA512=514c0655b4f1ef3deda2b51d2625ee957ca16d4e53d4a0a95da984e6897408ea0ed7bf9bae97f6ea3cb97a166f1b42e8e2d8f6291235fdcee8424858196ad38b
RUN cd /tmp && \
    npm pack --silent "corepack@${COREPACK_VERSION}" && \
    echo "${COREPACK_SHA512}  corepack-${COREPACK_VERSION}.tgz" | sha512sum -c - && \
    npm install --global --ignore-scripts "./corepack-${COREPACK_VERSION}.tgz" && \
    rm "corepack-${COREPACK_VERSION}.tgz" && \
    corepack enable && corepack prepare pnpm@12.15.0 --activate

# Dependencies first, for layer caching. pnpm-workspace.yaml carries the supply-chain
# settings (minimumReleaseAge, trustPolicy, strictDepBuilds); they apply here as in CI.
COPY patches ./patches
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc ./
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    pnpm config set store-dir /pnpm/store && \
    pnpm install --frozen-lockfile

COPY tsconfig.json tsconfig.build.json ./
COPY apps ./apps
COPY libs ./libs
RUN pnpm build && \
    find dist -name '*.test.js' -delete -o -name '*.test.js.map' -delete && \
    pnpm prune --prod --ignore-scripts

# ---------------------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS runtime

LABEL org.opencontainers.image.title="nautilus-mcp" \
      org.opencontainers.image.description="MCP gateway and policy signer for agents operating an Ocean Enterprise wallet" \
      org.opencontainers.image.licenses="LicenseRef-proprietary"

ENV NODE_ENV=production \
    NODE_OPTIONS="--enable-source-maps --disable-proto=delete"

# The distroless :nonroot image already runs as 65532; create /app as root so the runtime
# user cannot write to it.
USER 0:0
WORKDIR /app

# Files stay owned by root and are read-only for the runtime user (65532 "nonroot").
# package.json is needed at runtime: it declares "type": "module".
COPY --from=build /src/package.json ./package.json
COPY --from=build /src/node_modules ./node_modules
COPY --from=build /src/dist ./dist
# libs/db/client.js resolves the migrations as ../../../libs/db/migrations from
# dist/libs/db/client.js, i.e. /app/libs/db/migrations.
COPY --from=build /src/libs/db/migrations ./libs/db/migrations

USER 65532:65532

# gateway 3000, signer 3001
EXPOSE 3000 3001

ENTRYPOINT ["/nodejs/bin/node"]
CMD ["dist/apps/gateway/main.js"]
