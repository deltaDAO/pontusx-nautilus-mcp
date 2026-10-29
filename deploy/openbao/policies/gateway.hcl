# OpenBao policy for apps/gateway (Kubernetes auth role `nautilus-mcp-gateway`).
#
# The gateway stores secrets that humans enter on the secret page, the Nextcloud share
# passwords and system values, in KV v2 on its own mount `nautilus-secrets`. It has no
# signing access at all: everything under the secp256k1 plugin mount is denied.
#
# Placeholders, replaced by deploy/openbao/setup.sh:
#   __KV_MOUNT__    KV v2 mount (default: nautilus-secrets, gateway config BAO_KV_MOUNT)
#   __SECP_MOUNT__  mount path of the secp256k1 plugin (default: secp)
#
# Which layer enforces what (README, "Security model"): the NetworkPolicy decides WHICH
# PODS may open a TCP connection to OpenBao (port 8200); it cannot see URL paths. This
# policy decides WHICH PATHS a gateway token may use. The gateway can reach OpenBao (it
# needs KV), so keeping it away from signing rests on this policy. Run KV on a separate
# OpenBao instance to make the NetworkPolicy alone sufficient (point the gateway's
# BAO_ADDR at that instance).

# Per-owner secrets (secret page, URL elicitation). Owner scoping is enforced by the
# gateway (it checks the Keycloak `sub` before resolving a secretRef).
path "__KV_MOUNT__/data/users/*" {
  capabilities = ["create", "read", "update", "delete"]
}
path "__KV_MOUNT__/metadata/users/*" {
  capabilities = ["read", "list", "delete"]
}

# System values owned by the gateway (Nextcloud share passwords, admin-page imports).
path "__KV_MOUNT__/data/system/*" {
  capabilities = ["create", "read", "update", "delete"]
}
path "__KV_MOUNT__/metadata/system/*" {
  capabilities = ["read", "list", "delete"]
}

# Audit chain anchors (`cli.js audit anchor`, hourly), one entry per anchored head at
# audit-anchors/<seq>. Write-once from the gateway's point of view: `create` only (no
# `update`, so an existing anchor can never be replaced; the CLI also sends cas=0), and no
# delete or destroy. Every write also lands in the OpenBao audit devices.
path "__KV_MOUNT__/data/audit-anchors/*" {
  capabilities = ["create", "read"]
}
path "__KV_MOUNT__/metadata/audit-anchors" {
  capabilities = ["list"]
}
path "__KV_MOUNT__/metadata/audit-anchors/*" {
  capabilities = ["read", "list"]
}

# ---- Explicit denies --------------------------------------------------------------------

# Nothing on the signing plugin: not sign, not read, not list, not generate.
path "__SECP_MOUNT__" {
  capabilities = ["deny"]
}
path "__SECP_MOUNT__/*" {
  capabilities = ["deny"]
}

# No destroy of anchors (destroy and delete endpoints of KV v2).
path "__KV_MOUNT__/destroy/audit-anchors/*" {
  capabilities = ["deny"]
}
path "__KV_MOUNT__/delete/audit-anchors/*" {
  capabilities = ["deny"]
}

# No system paths (mounts, policies, auth methods, audit devices).
path "sys/*" {
  capabilities = ["deny"]
}
