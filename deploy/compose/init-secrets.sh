#!/bin/sh
# Writes the compose secrets as files under ./secrets (git-ignored) from .env.
# Each file is bind-mounted read-only at /run/secrets/<name>; compose `secrets:` are not used
# because the hardened services run with a read-only root filesystem.
set -eu
cd "$(dirname "$0")"
[ -f .env ] || { echo "copy .env.example to .env first" >&2; exit 1; }
set -a
. ./.env
set +a
umask 077
mkdir -p secrets
write() { printf '%s' "$2" > "secrets/$1"; chmod 0644 "secrets/$1"; }
write db_owner_password "$POSTGRES_PASSWORD"
write db_owner_url "$DATABASE_OWNER_URL"
write db_app_password "$DB_APP_PASSWORD"
write db_audit_writer_password "$DB_AUDIT_WRITER_PASSWORD"
write db_audit_reader_password "$DB_AUDIT_READER_PASSWORD"
write db_app_url "$DATABASE_URL"
write db_audit_writer_url "$AUDIT_DATABASE_URL"
write db_audit_reader_url "$AUDIT_READER_DATABASE_URL"
write kc_gateway_client_secret "$KC_GATEWAY_CLIENT_SECRET"
write kc_signer_client_secret "$KC_SIGNER_CLIENT_SECRET"
write session_secret "$SESSION_SECRET"
write rpc_url "$RPC_URL"
write signer_local_private_key "$SIGNER_LOCAL_PRIVATE_KEY"
write nextcloud_admin_password "$NEXTCLOUD_ADMIN_PASSWORD"
write nextcloud_app_password "$NEXTCLOUD_APP_PASSWORD"
write pontusx_access_key "$PONTUSX_ACCESS_KEY"
# DDO store: always written (empty when unused) so the bind mounts exist.
write ipfs_upload_authorization "${IPFS_UPLOAD_AUTHORIZATION:-}"
write s3_write_secret_access_key "${S3_WRITE_SECRET_ACCESS_KEY:-}"
write s3_read_secret_access_key "${S3_READ_SECRET_ACCESS_KEY:-}"
# The folder is private to the developer (0700); the files are world-readable inside it
# only so the non-root container users (uid 65532 and others) can read the bind mounts.
echo "wrote $(ls secrets | wc -l | tr -d ' ') secret files to deploy/compose/secrets/"
