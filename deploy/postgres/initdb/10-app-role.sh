#!/bin/sh
# Runs once, when Postgres first creates its data directory. It creates the
# least-privileged runtime role the server connects as. Migrations still run as
# the owner, POSTGRES_USER, and the grants for this role come from migrations 0003 and 0004.
set -eu
# Compose refuses an empty value too; this check keeps the script safe when run by hand.
if [ -z "${POSTGRES_APP_PASSWORD:-}" ]; then
  echo "POSTGRES_APP_PASSWORD is empty: refusing to create the runtime role" >&2
  exit 1
fi
psql -v ON_ERROR_STOP=1 \
  -v dbname="$POSTGRES_DB" \
  --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
\getenv app_password POSTGRES_APP_PASSWORD
CREATE ROLE pentagi_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD :'app_password';
GRANT CONNECT ON DATABASE :"dbname" TO pentagi_app;
GRANT USAGE ON SCHEMA public TO pentagi_app;
EOSQL
