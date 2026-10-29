# Hardened OpenBao server configuration (one node of a 3-node Raft cluster).
#
# For Kubernetes, charts/nautilus-mcp renders the same settings into the openbao subchart
# (values `openbao.server.ha.raft.config`). This file is for a dedicated VM install, which
# the design doc recommends for the signing instance (§ Security, "Host").
#
# Never store unseal keys or the root token on this host. Use a KMS seal (below) or
# Shamir shares held offline by separate people (deploy/openbao/RUNBOOK.md).

ui            = false
disable_mlock = false            # keep keys out of swap; needs CAP_IPC_LOCK (systemd: LimitMEMLOCK=infinity)
plugin_directory = "/usr/local/libexec/openbao"   # owned by root, mode 0755; secpsign 0555
log_level     = "info"
log_format    = "json"

api_addr     = "https://bao-1.example.internal:8200"
cluster_addr = "https://bao-1.example.internal:8201"

listener "tcp" {
  address                  = "0.0.0.0:8200"
  cluster_address          = "0.0.0.0:8201"
  tls_cert_file            = "/etc/openbao/tls/tls.crt"
  tls_key_file             = "/etc/openbao/tls/tls.key"
  tls_min_version          = "tls13"
  # Optional: require client certificates (signer and gateway present cert-manager certs).
  # tls_client_ca_file           = "/etc/openbao/tls/clients-ca.crt"
  # tls_require_and_verify_client_cert = true
  x_forwarded_for_authorized_addrs = ""
}

storage "raft" {
  path    = "/var/lib/openbao/raft"
  node_id = "bao-1"

  retry_join {
    leader_api_addr     = "https://bao-2.example.internal:8200"
    leader_ca_cert_file = "/etc/openbao/tls/ca.crt"
  }
  retry_join {
    leader_api_addr     = "https://bao-3.example.internal:8200"
    leader_ca_cert_file = "/etc/openbao/tls/ca.crt"
  }
}

# ---- Seal: pick ONE ---------------------------------------------------------------------
# Without a seal stanza OpenBao uses Shamir (3-of-5, see RUNBOOK.md).
# Credentials for the KMS come from the platform identity (instance role, workload
# identity, managed identity), never from this file.

# seal "awskms" {
#   region     = "eu-central-1"
#   kms_key_id = "arn:aws:kms:eu-central-1:111122223333:key/REPLACE-ME"
# }

# seal "gcpckms" {
#   project    = "REPLACE-ME"
#   region     = "europe-west3"
#   key_ring   = "openbao"
#   crypto_key = "openbao-unseal"
# }

# seal "azurekeyvault" {
#   tenant_id  = "REPLACE-ME"
#   vault_name = "REPLACE-ME"
#   key_name   = "openbao-unseal"
# }

# ---- Audit devices (declarative; OpenBao 2.x refuses to enable them via the API) --------
# With several devices a request succeeds if at least one records it; with none OpenBao
# refuses the request (fail closed).
audit "file" "file" {
  description = "local audit log, shipped to the SIEM by the log agent"
  options {
    file_path = "/var/log/openbao/audit.log"
    mode      = "0600"
  }
}

audit "socket" "siem" {
  description = "direct stream to the SIEM collector"
  options {
    address     = "siem-collector.example.internal:9090"
    socket_type = "tcp"
  }
}

audit "syslog" "syslog" {
  options {
    tag      = "openbao"
    facility = "AUTH"
  }
}

telemetry {
  disable_hostname          = true
  prometheus_retention_time = "30s"
}
