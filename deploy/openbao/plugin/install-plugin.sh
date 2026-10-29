#!/bin/sh
# Copies the secp256k1 plugin into OpenBao's plugin directory (an emptyDir shared with the
# OpenBao container), after checking its sha256 against EXPECTED_SHA256.
#
# EXPECTED_SHA256 comes from the deployment (Helm values / compose env), not from this
# image, so a swapped image is detected. The same value is used when the plugin is
# registered in the catalog (`bao plugin register -sha256=...`), so OpenBao verifies the
# binary again every time it starts the plugin.
set -eu

TARGET_DIR="${TARGET_DIR:-/openbao/plugins}"
SOURCE=/plugin/secpsign

if [ -z "${EXPECTED_SHA256:-}" ]; then
  echo "install-plugin: EXPECTED_SHA256 is not set; refusing to install an unverified plugin" >&2
  exit 1
fi

ACTUAL="$(sha256sum "$SOURCE" | cut -d' ' -f1)"
if [ "$ACTUAL" != "$EXPECTED_SHA256" ]; then
  echo "install-plugin: sha256 mismatch: expected $EXPECTED_SHA256, got $ACTUAL" >&2
  exit 1
fi

cp "$SOURCE" "$TARGET_DIR/secpsign"
chmod 0555 "$TARGET_DIR/secpsign"
echo "install-plugin: installed secpsign sha256=$ACTUAL into $TARGET_DIR"
