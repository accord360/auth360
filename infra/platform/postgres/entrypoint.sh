#!/bin/sh
set -eu
# Stage only database passwords for the postgres runtime UID; source volumes
# remain read-only and their application-specific permissions stay unchanged.
mkdir -p /run/auth360-postgres
chmod 700 /run/auth360-postgres
for service in platform platform_auth; do
  case "$service" in
    platform) source=/platform-config/database-password ;;
    platform_auth) source=/secrets/database-password ;;
  esac
  cp "$source" "/run/auth360-postgres/$service"
  chmod 400 "/run/auth360-postgres/$service"
done
mkdir -p /postgres-secrets
if [ ! -s /postgres-secrets/admin-password ]; then
  umask 077
  head -c 48 /dev/urandom | base64 > /postgres-secrets/admin-password
fi
chown -R postgres:postgres /run/auth360-postgres /postgres-secrets
exec /usr/local/bin/docker-entrypoint.sh "$@"
