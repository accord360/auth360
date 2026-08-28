#!/usr/bin/env bash
# End-to-end journey for the `improve-realm-oauth-onboarding` change, driven against the running
# `apps` Compose profile (API 3001, Postgres 5432; no UI/browser step — see
# `principal-identity-browser-e2e.mjs`'s header for why that file is retired and not a template).
#
# Signs up and verifies a management User, creates the "Finsnap Dev" Realm, completes the guided
# Resource Server and OAuth Client setup, grants a Client an allowed scope from its detail page and
# confirms the grant on both the Client's and the Resource Server's detail pages, provisions and
# activates a distinct Realm User from the local console link, grants that Realm User access to the
# interactive Client, exercises both the authorization-code + S256 PKCE grant and the
# client-credentials grant, and calls `apps/examples/basic-example` with a real issued access token.
#
# Requires the API to be running with AUTH360_SIGNING_BACKEND=local_dev (see
# apps/auth360-api/.env.example) so this journey activates a real signing key through the same
# console endpoint an administrator uses, rather than seeding one directly into the database the
# way older journeys in this directory do.
#
# Usage: realm-oauth-onboarding-journey.sh <path-to-api-stderr-log>
#   With ENVIRONMENT=local, the log contains the API's explicit
#   `[auth360-development-communication] kind=... recipient=... action_url=...` lines this script
#   reads activation links from.
set -uo pipefail

API=${AUTH360_E2E_API_URL:-http://localhost:3001}
LOG="$1"
PSQL_URL=${PSQL_URL:-postgres://postgres:postgres@localhost:5432/auth360}
PASS='Sup3rSecret!Passw0rd'
STAMP=$(date +%s)
OWNER="onboarding-owner+${STAMP}@example.com"

ok=0; fail=0
step() { printf '%-64s' "$1"; }
expect() { # expect <actual> <wanted...>
  local actual=$1; shift
  for want in "$@"; do
    if [ "$actual" = "$want" ]; then echo "PASS ($actual)"; ok=$((ok+1)); return 0; fi
  done
  echo "FAIL (got $actual, wanted $*)"; fail=$((fail+1)); return 1
}
code() { curl -s -o /tmp/roj.body -w '%{http_code}' "$@"; }
body() { cat /tmp/roj.body; }
jf() { python3 -c "import json,sys; d=json.load(sys.stdin); print(d$1)"; } # jf '["id"]' < body
psql_c() {
  if command -v psql >/dev/null 2>&1; then
    psql "$PSQL_URL" -tA -c "$1"
  else
    docker compose exec -T postgres psql -U postgres -d auth360 -tA -c "$1"
  fi
}
# The action URL is `.../signup?token=<token>` or `.../recover?token=<token>`; only two
# communication kinds exist (`verify_signup`, `access_invitation`), so a recipient match is enough.
token_for() {
  local url
  url=$(grep -a "recipient=$1 " "$LOG" | tail -1 | sed -n 's/.*action_url=//p')
  echo "$url" | sed -n 's/.*[?&]token=\([^&[:space:]]*\).*/\1/p'
}

echo "== management signup, verification, login =="

step "signup start"
c=$(code -X POST "$API/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"display_name\":\"Onboarding Owner\",\"tenant_name\":\"Onboarding Tenant ${STAMP}\",\"password\":\"$PASS\"}")
expect "$c" 202

sleep 0.4
TOK=$(token_for "$OWNER")
step "verification-log capture"
[ -n "$TOK" ] && expect captured captured || expect missing captured

step "verify signup"
c=$(code -X POST "$API/signup/verify" -H 'content-type: application/json' -d "{\"token\":\"$TOK\"}")
expect "$c" 200
TENANT=$(body | jf '["tenant_id"]')

step "login"
c=$(code -X POST "$API/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"password\":\"$PASS\"}")
expect "$c" 200
SESSION=$(body | jf '["session_handle"]')
AUTH="Cookie: auth360_management_session=$SESSION"

step "select tenant"
c=$(code -X POST "$API/tenants/$TENANT/select" -H "$AUTH")
expect "$c" 200

echo "== Realm overview: create the Finsnap Dev realm =="

REALM_SLUG="finsnap-dev-${STAMP}"
step "create realm"
c=$(code -X POST "$API/tenants/$TENANT/realms" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"slug\":\"$REALM_SLUG\",\"name\":\"Finsnap Dev\"}")
expect "$c" 201 200
REALM=$(body | jf '["id"]')
echo "   realm=$REALM slug=$REALM_SLUG"
PREFIX="$API/tenants/$TENANT/realms/$REALM"

step "onboarding checklist reads (starts incomplete)"
c=$(code "$PREFIX/onboarding" -H "$AUTH")
expect "$c" 200

echo "== Realm overview: activate a signing key =="

step "generate signing key"
c=$(code -X POST "$PREFIX/signing-keys" -H "$AUTH")
if [ "$c" = 503 ]; then
  echo
  echo "The running API needs AUTH360_SIGNING_BACKEND=local_dev to activate a signing key."
  echo "Restart it with that set (see apps/auth360-api/.env.example) and re-run this journey."
  echo
  echo "==== $ok passed, $((fail + 1)) failed ===="
  exit 1
fi
expect "$c" 201

echo "== Resource Servers page: create a protected resource and a scope =="

AUDIENCE="https://hello-api-${STAMP}.example.test"
step "create resource server"
c=$(code -X POST "$PREFIX/resources" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"name\":\"Hello API\",\"audience\":\"$AUDIENCE\",\"require_dpop\":false}")
expect "$c" 201
RESOURCE=$(body | jf '["id"]')

step "create scope"
c=$(code -X POST "$PREFIX/resources/$RESOURCE/scopes" -H "$AUTH" -H 'content-type: application/json' \
  -d '{"name":"hello:read","description":"Read hello"}')
expect "$c" 201
SCOPE=$(body | jf '["id"]')

step "resource server detail page lists the new scope"
c=$(code "$PREFIX/resources" -H "$AUTH")
expect "$c" 200
SCOPE_LISTED=$(body | python3 -c "
import json, sys
resources = json.load(sys.stdin)
resource = next(r for r in resources if r['id'] == '$RESOURCE')
print('hello:read' in [s['name'] for s in resource['scopes']])
")
step "  scope confirmed on the resource server"
expect "$SCOPE_LISTED" True

echo "== Realm Clients page: create an interactive Client and a machine Client =="

step "create native (interactive) client"
c=$(code -X POST "$PREFIX/oauth-clients" -H "$AUTH" -H 'content-type: application/json' \
  -d '{"name":"Finsnap Native","application_type":"native","callback_uri":"http://127.0.0.1:4321/callback"}')
expect "$c" 201
NATIVE_CLIENT=$(body | jf '["id"]')

step "create machine-to-machine client"
c=$(code -X POST "$PREFIX/oauth-clients" -H "$AUTH" -H 'content-type: application/json' \
  -d '{"name":"Finsnap Service","application_type":"machine_to_machine"}')
expect "$c" 201
MACHINE_CLIENT=$(body | jf '["id"]')

step "create one-time credential for the machine client"
c=$(code -X POST "$PREFIX/oauth-clients/$MACHINE_CLIENT/credentials" -H "$AUTH" -H 'content-type: application/json' \
  -d '{"expires_at":null}')
expect "$c" 201
MACHINE_SECRET=$(body | jf '["secret"]')

echo "== Client detail page: grant an allowed scope and confirm it =="

step "grant the scope to the machine client"
c=$(code -X POST "$PREFIX/oauth-clients/$MACHINE_CLIENT/scopes/$SCOPE" -H "$AUTH")
expect "$c" 201

# The native client also needs the scope granted: interactive readiness requires an allowed scope
# on the interactive Client itself, not just that the scope exists somewhere in the Realm.
step "grant the scope to the native client"
c=$(code -X POST "$PREFIX/oauth-clients/$NATIVE_CLIENT/scopes/$SCOPE" -H "$AUTH")
expect "$c" 201

step "client detail page shows the granted scope"
c=$(code "$PREFIX/oauth-clients" -H "$AUTH")
expect "$c" 200
GRANTED=$(body | python3 -c "
import json, sys
clients = json.load(sys.stdin)
machine = next(c for c in clients if c['id'] == '$MACHINE_CLIENT')
native = next(c for c in clients if c['id'] == '$NATIVE_CLIENT')
machine_ok = '$SCOPE' in [s['scope_id'] for s in machine['allowed_scopes']]
native_ok = '$SCOPE' in [s['scope_id'] for s in native['allowed_scopes']]
print(machine_ok and native_ok)
")
step "  scope confirmed on both clients"
expect "$GRANTED" True

echo "== provision and activate a distinct Realm User (Realm overview's inline action) =="

OWNER_USER_ID=$(psql_c "SELECT user_id FROM user_identifiers WHERE normalized_value='$OWNER'")

step "provision a test Realm User from the acting administrator"
c=$(code -X POST "$PREFIX/provision-management-user" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"user_id\":\"$OWNER_USER_ID\"}")
expect "$c" 201
step "  no token leaked in the provisioning response"
[ "$(body | grep -c token)" = "0" ] && expect ok ok || expect leaked ok
REALM_USER_ID=$(body | jf '["id"]')

sleep 0.4
RTOK=$(token_for "$OWNER")
step "activation link captured from the local console"
[ -n "$RTOK" ] && expect captured captured || expect missing captured

step "realm user completes activation, setting their own credential"
c=$(code -X POST "$API/realm/recovery/complete" -H 'content-type: application/json' \
  -d "{\"token\":\"$RTOK\",\"password\":\"$PASS\"}")
expect "$c" 200

step "realm login now succeeds"
c=$(code -X POST "$API/realm/$REALM/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"password\":\"$PASS\"}")
expect "$c" 200

step "grant the realm user access to the native client"
c=$(code -X POST "$PREFIX/clients/$NATIVE_CLIENT/access/users" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"realm_user_id\":\"$REALM_USER_ID\"}")
expect "$c" 201

echo "== authorization-code + S256 PKCE flow (native client, hello:read) =="

CODE_VERIFIER="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~abc"
CODE_CHALLENGE=$(python3 -c "
import hashlib, base64
digest = hashlib.sha256('$CODE_VERIFIER'.encode()).digest()
print(base64.urlsafe_b64encode(digest).decode().rstrip('='))
")

step "authorize redirects to hosted login with an opaque interaction handle"
LOC=$(curl -s -o /dev/null -w '%{redirect_url}' \
  "$API/realms/$REALM_SLUG/oauth/authorize?response_type=code&client_id=$NATIVE_CLIENT&redirect_uri=http%3A%2F%2F127.0.0.1%3A4321%2Fcallback&scope=hello%3Aread&state=xyz&code_challenge=$CODE_CHALLENGE&code_challenge_method=S256")
HANDLE=$(echo "$LOC" | sed -n 's/.*[?&]interaction=\([^&]*\).*/\1/p')
[ -n "$HANDLE" ] && expect captured captured || expect missing captured

step "hosted login with the activated realm user"
c=$(code -X POST "$API/oauth/interaction/$HANDLE/login" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"password\":\"$PASS\"}")
expect "$c" 200

step "consent approval returns a redirect carrying a code"
c=$(code -X POST "$API/oauth/interaction/$HANDLE/consent" -H 'content-type: application/json' -d '{"approve":true}')
expect "$c" 200
REDIRECT_TO=$(body | jf '["redirect_to"]')
AUTHZ_CODE=$(echo "$REDIRECT_TO" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')

step "authorization-code exchange (public client, client_id in the body)"
c=$(code -X POST "$API/realms/$REALM_SLUG/oauth/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  -d "grant_type=authorization_code&client_id=$NATIVE_CLIENT&code=$AUTHZ_CODE&redirect_uri=http%3A%2F%2F127.0.0.1%3A4321%2Fcallback&code_verifier=$CODE_VERIFIER")
expect "$c" 200
AUTHZ_ACCESS_TOKEN=$(body | jf '["access_token"]')

echo "== client-credentials flow (machine client, hello:read) =="

step "client_credentials token request"
c=$(code -X POST "$API/realms/$REALM_SLUG/oauth/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --user "$MACHINE_CLIENT:$MACHINE_SECRET" \
  -d 'grant_type=client_credentials&scope=hello%3Aread')
expect "$c" 200
MACHINE_ACCESS_TOKEN=$(body | jf '["access_token"]')

echo "== apps/examples/basic-example: call the protected resource =="

(cd "$(dirname "$0")/.." && \
  AUTH360_ISSUER="$API/realms/$REALM_SLUG" \
  AUTH360_AUDIENCE="$AUDIENCE" \
  AUTH360_REQUIRED_SCOPE="hello:read" \
  HELLO_SERVER_ADDR="127.0.0.1:4111" \
  cargo run --quiet -p auth360-hello-resource-server >/tmp/roj.hello.log 2>&1 &)

step "protected resource server becomes ready"
attempts=0
until curl -s -o /dev/null --max-time 1 "http://127.0.0.1:4111/hello/probe" || [ "$attempts" -ge 60 ]; do
  sleep 0.5
  attempts=$((attempts + 1))
done
[ "$attempts" -lt 60 ] && expect ready ready || expect timeout ready

step "protected resource call with the client_credentials token"
c=$(code "http://127.0.0.1:4111/hello/FinsnapDev" -H "Authorization: Bearer $MACHINE_ACCESS_TOKEN")
expect "$c" 200

step "protected resource refuses a request with no bearer token"
c=$(code "http://127.0.0.1:4111/hello/FinsnapDev")
expect "$c" 401

pkill -f "target/debug/auth360-hello-resource-server" >/dev/null 2>&1 || true

echo "== no secret or token material leaked into the API log =="

absent_from_log() { # absent_from_log <label> <value>
  step "$1 is absent from the log"
  if [ -z "$2" ]; then
    expect "empty-value" clean
  elif grep -qF "$2" "$LOG"; then
    expect leaked clean
  else
    expect clean clean
  fi
}
absent_from_log "the machine client's one-time secret" "$MACHINE_SECRET"
absent_from_log "the authorization-code access token" "$AUTHZ_ACCESS_TOKEN"
absent_from_log "the client_credentials access token" "$MACHINE_ACCESS_TOKEN"

echo
echo "==== $ok passed, $fail failed ===="
exit $([ "$fail" -eq 0 ] && echo 0 || echo 1)
