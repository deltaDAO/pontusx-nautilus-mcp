#!/bin/sh
# Compose development only: sets the passwords of the roles the migrations created
# (nautilus_app, audit_writer, audit_reader). In production the operator does this, or
# CloudNativePG managed roles (Helm chart). Passwords are read from secret files.
set -eu
psql -v ON_ERROR_STOP=1 "$(cat /run/secrets/db_owner_url)" <<SQL
\set app_pw \`cat /run/secrets/db_app_password\`
\set writer_pw \`cat /run/secrets/db_audit_writer_password\`
\set reader_pw \`cat /run/secrets/db_audit_reader_password\`
ALTER ROLE nautilus_app PASSWORD :'app_pw';
ALTER ROLE audit_writer PASSWORD :'writer_pw';
ALTER ROLE audit_reader PASSWORD :'reader_pw';
SQL
echo "db-roles: passwords set"
