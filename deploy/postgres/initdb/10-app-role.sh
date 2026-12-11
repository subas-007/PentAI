#!/bin/sh
# Runs once, when Postgres first creates its data directory. It creates the
# least-privileged runtime role the server connects as. Migrations still run as
# the owner, POSTGRES_USER, and the grants for this role come from migration 0003.
set -eu
psql -v ON_ERROR_STOP=1 \
  -v app_password="$POSTGRES_APP_PASSWORD" \
  -v dbname="$POSTGRES_DB" \
  --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
CREATE ROLE pentagi_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD :'app_password';
GRANT CONNECT ON DATABASE :"dbname" TO pentagi_app;
GRANT USAGE ON SCHEMA public TO pentagi_app;
EOSQL
