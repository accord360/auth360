#!/bin/sh
set -eu
# Compose file-backed secrets retain host ownership. Copy once without printing
# material, then drop privileges before starting the HTTP server.
umask 077
if [ -n "${DEMO_CLIENT_SECRET_FILE:-}" ]; then
  cp "$DEMO_CLIENT_SECRET_FILE" /tmp/demo-client-secret
  chown node:node /tmp/demo-client-secret
  chmod 600 /tmp/demo-client-secret
  export DEMO_CLIENT_SECRET_FILE=/tmp/demo-client-secret
fi
exec su-exec node "$@"
