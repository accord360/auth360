#!/bin/sh
set -eu
export PLATFORM_DATABASE_PASSWORD="$(cat /run/auth360-postgres/platform)"
export PLATFORM_AUTH_DATABASE_PASSWORD="$(cat /run/auth360-postgres/platform_auth)"
psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set ON_ERROR_STOP=1 <<'SQL'
\getenv platform_password PLATFORM_DATABASE_PASSWORD
\getenv identity_password PLATFORM_AUTH_DATABASE_PASSWORD
CREATE ROLE platform LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'platform_password';
CREATE ROLE platform_auth LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'identity_password';
REVOKE ALL ON DATABASE auth360 FROM PUBLIC;
GRANT CONNECT ON DATABASE auth360 TO platform, platform_auth;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA platform AUTHORIZATION platform;
CREATE SCHEMA platform_auth AUTHORIZATION platform_auth;
ALTER ROLE platform IN DATABASE auth360 SET search_path = platform;
ALTER ROLE platform_auth IN DATABASE auth360 SET search_path = platform_auth;
SQL
unset PLATFORM_DATABASE_PASSWORD PLATFORM_AUTH_DATABASE_PASSWORD
