#!/bin/sh
# Compose development only. Configures the dev-mode OpenBao with the same script and
# policies as production (deploy/openbao/setup.sh), then issues two SCOPED, periodic tokens:
#   /tokens/gateway/token  policy nautilus-mcp-gateway (KV only), mounted only into the gateway
#   /tokens/signer/token   policy nautilus-signer (sign on one key), mounted only into the signer
# The dev root token is used only by this one-shot container and never reaches an app.
# In Kubernetes there are no static tokens at all (Kubernetes auth, see the Helm chart).
set -eu

export K8S_AUTH=false

until bao status >/dev/null 2>&1; do sleep 1; done

/deploy/openbao/setup.sh base

# Dev mode keeps everything in memory: after a restart the key is gone, so make a new one.
if [ ! -s /tokens/signer/wallet-address ] || ! bao read "secp/keys/$(cat /tokens/signer/wallet-address)" >/dev/null 2>&1; then
  rm -f /tokens/signer/wallet-address
  /deploy/openbao/setup.sh create-account > /tokens/signer/wallet-address.new
  mv /tokens/signer/wallet-address.new /tokens/signer/wallet-address
fi
WALLET_ADDRESS="$(cat /tokens/signer/wallet-address)" /deploy/openbao/setup.sh signer

umask 077
bao token create -orphan -period=24h -policy=nautilus-mcp-gateway -no-default-policy \
  -display-name=compose-gateway -field=token > /tokens/gateway/token
bao token create -orphan -period=24h -policy=nautilus-signer -no-default-policy \
  -display-name=compose-signer -field=token > /tokens/signer/token
chmod 0444 /tokens/gateway/token /tokens/signer/token /tokens/signer/wallet-address

echo "openbao-dev-setup: wallet $(cat /tokens/signer/wallet-address) (generated inside OpenBao)"
