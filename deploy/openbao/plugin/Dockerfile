# syntax=docker/dockerfile:1.10
#
# The secp256k1 signing plugin for OpenBao: our maintained fork openbao-plugin-secp256k1
# (Apache-2.0; key generation and digest signing only, no import or export).
#
#   docker buildx build --build-context plugin-src=<source> -t <registry>/nautilus-mcp-openbao-plugin:<commit> deploy/openbao/plugin
#
# <source> is the plugin repository at a reviewed commit: a local checkout
# (../openbao-plugin-secp256k1) or a git URL pinned to a commit
# (https://github.com/deltaDAO/openbao-plugin-secp256k1.git#5160925b3f4f36b0eb514c0f950c30e631886c3e).
#
# The image only carries the plugin binary, its sha256, LICENSE/NOTICE and a copy script.
# It is used as an init container that copies the binary into OpenBao's plugin_directory
# after checking the sha256 against the value pinned in the Helm values (see
# install-plugin.sh). The OpenBao image itself stays the unmodified upstream image.

ARG GO_IMAGE=golang:1.26.10-alpine3.24@sha256:a2012b4a1d1f9f7e9f44e0d39b805a901e856b1dd80b4e6ee4338db547050308
ARG RUNTIME_IMAGE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

FROM ${GO_IMAGE} AS build

# Offline build from the plugin's vendored modules (checked against its go.sum); the
# toolchain is the pinned image's (no automatic toolchain download).
ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOFLAGS="-mod=vendor -trimpath" \
    GOPROXY=off

WORKDIR /build
COPY --from=plugin-src . .
RUN --network=none test -z "$(gofmt -l main.go backend)" && go vet ./... && go test -count=1 ./... && \
    go build -ldflags="-s -w -buildid=" -o /out/secpsign . && \
    cd /out && sha256sum secpsign | tee secpsign.sha256 && \
    cp /build/LICENSE /build/NOTICE /out/

FROM ${RUNTIME_IMAGE}

LABEL org.opencontainers.image.title="nautilus-mcp-openbao-plugin" \
      org.opencontainers.image.description="openbao-plugin-secp256k1 (key generation and digest signing) for OpenBao" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/secpsign /out/secpsign.sha256 /out/LICENSE /out/NOTICE /plugin/
COPY install-plugin.sh /usr/local/bin/install-plugin.sh
# Pick up Alpine security fixes released after the pinned base image (the plugin
# binary and its sha256 come from the build stage and are unaffected).
RUN apk upgrade --no-cache && \
    chmod 0555 /plugin/secpsign /usr/local/bin/install-plugin.sh && \
    mkdir -p /openbao/plugins && chown 65532:65532 /openbao/plugins

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/install-plugin.sh"]
