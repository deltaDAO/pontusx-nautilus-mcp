# OpenBao policy for apps/signer (Kubernetes auth role `nautilus-signer`).
#
# The signer is the only identity that can sign with the organisation wallet. It computes
# every digest itself, after its transaction policy has accepted the request, and asks
# the secp256k1 plugin to sign that digest. Nothing else is allowed.
#
# Placeholders, replaced by deploy/openbao/setup.sh:
#   __SECP_MOUNT__      mount path of the secp256k1 plugin (default: secp)
#   __WALLET_ADDRESS__  the wallet address, lowercase 0x-hex, as the plugin stores it
#
# ACL notes (OpenBao/Vault semantics):
# - An exact path beats any `+` or `*` pattern, so the two grants below are not shadowed
#   by the denies that follow, and the denies cover every other account.
# - `deny` on a path wins over any grant on the SAME path from another policy attached to
#   the token. It does not override a more specific grant from another policy, so never
#   attach a broader policy to this role.

# Sign a 32-byte digest (openbao-plugin-secp256k1: POST keys/<address>/sign is `update`).
path "__SECP_MOUNT__/keys/__WALLET_ADDRESS__/sign" {
  capabilities = ["update"]
}

# Read the key's public data (address, public key) for the startup self-check.
# Read only: `delete` on this path is not granted, so the signer cannot remove the key.
path "__SECP_MOUNT__/keys/__WALLET_ADDRESS__" {
  capabilities = ["read"]
}

# ---- Explicit denies --------------------------------------------------------------------
# The plugin has no import or export API; these denies keep it that way if a future
# version or a different plugin on this mount ever adds one.

# Key generation and listing (key ceremony only, with an administrator token).
path "__SECP_MOUNT__/keys" {
  capabilities = ["deny"]
}
path "__SECP_MOUNT__/keys/" {
  capabilities = ["deny"]
}

# Every other key (read, delete) and every sub-path of every other key.
path "__SECP_MOUNT__/keys/+" {
  capabilities = ["deny"]
}
path "__SECP_MOUNT__/keys/+/*" {
  capabilities = ["deny"]
}

# Anything outside keys/ on the mount (e.g. an export or import endpoint).
path "__SECP_MOUNT__/export" {
  capabilities = ["deny"]
}
path "__SECP_MOUNT__/export/*" {
  capabilities = ["deny"]
}
path "__SECP_MOUNT__/import" {
  capabilities = ["deny"]
}
path "__SECP_MOUNT__/import/*" {
  capabilities = ["deny"]
}

# Plugin configuration and mount tuning.
path "__SECP_MOUNT__/config" {
  capabilities = ["deny"]
}
path "__SECP_MOUNT__/config/*" {
  capabilities = ["deny"]
}

# No secrets, no system paths.
path "nautilus-secrets/*" {
  capabilities = ["deny"]
}
path "sys/*" {
  capabilities = ["deny"]
}
