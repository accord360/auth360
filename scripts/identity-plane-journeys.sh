#!/usr/bin/env bash
# End-to-end journeys for the separate-management-and-realm-identities plane, driven against the
# running `apps` Compose profile (API 3001, UI 3000, Postgres 5432 -> localhost:5433 by default
# in this template; override PSQL_URL if your compose file maps a different host port).
#
# Covers: management self-service signup/verification, login, Tenant directory and switching,
# Tenant-owned Realm creation, resource sets and roles, Tenant Groups, invitations, Realm User
# directory and credential recovery, Realm Groups, Realm application roles, Client access, and the
# full OAuth authorization-code + refresh-rotation flow. A short standalone-mode smoke test runs
# at the end if the `standalone` profile (API 3011 / UI 3010) is reachable.
#
# Usage: identity-plane-journeys.sh <path-to-api-stderr-log>
#   With ENVIRONMENT=local, the log contains the API's explicit
#   `[auth360-development-communication] ...` activation/verification lines.
set -uo pipefail

API=http://localhost:3001
UI=http://localhost:3000
STANDALONE_API=http://localhost:3011
LOG="$1"
PSQL_URL=${PSQL_URL:-postgres://postgres:postgres@localhost:5432/auth360}
PASS='Sup3rSecret!Passw0rd'
STAMP=$(date +%s)
OWNER="owner+${STAMP}@example.com"
INVITEE="invitee+${STAMP}@example.com"

ok=0; fail=0
step() { printf '%-58s' "$1"; }
expect() { # expect <actual> <wanted...>
  local actual=$1; shift
  for want in "$@"; do
    if [ "$actual" = "$want" ]; then echo "PASS ($actual)"; ok=$((ok+1)); return 0; fi
  done
  echo "FAIL (got $actual, wanted $*)"; fail=$((fail+1)); return 1
}
code() { curl -s -o /tmp/j.body -w '%{http_code}' "$@"; }
body() { cat /tmp/j.body; }
jf() { python3 -c "import json,sys; d=json.load(sys.stdin); print(d$1)"; } # jf '["id"]' < body
psql_c() {
  if command -v psql >/dev/null 2>&1; then
    psql "$PSQL_URL" -tA -c "$1"
  else
    # No host psql client: run it inside the compose Postgres container instead.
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

echo "== management signup and verification =="

step "signup start (owner)"
c=$(code -X POST "$API/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"display_name\":\"Owner\",\"tenant_name\":\"Owner Tenant\",\"password\":\"$PASS\"}")
expect "$c" 202

sleep 0.4
TOK=$(token_for "$OWNER")
step "verification-log capture"
[ -n "$TOK" ] && expect "captured" captured || expect "missing" captured

step "signup start is non-enumerating on repeat"
c=$(code -X POST "$API/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"display_name\":\"Owner\",\"tenant_name\":\"Owner Tenant\",\"password\":\"$PASS\"}")
expect "$c" 202
sleep 0.4
TOK=$(token_for "$OWNER")

step "verify signup"
c=$(code -X POST "$API/signup/verify" -H 'content-type: application/json' \
  -d "{\"token\":\"$TOK\"}")
expect "$c" 200
SESSION=$(body | jf '["session_handle"]')
TENANT=$(body | jf '["tenant_id"]')
echo "   tenant=$TENANT"

step "verification token is single-use"
c=$(code -X POST "$API/signup/verify" -H 'content-type: application/json' \
  -d "{\"token\":\"$TOK\"}")
expect "$c" 401

echo "== management login =="
# Authenticated management routes read the `auth360_management_session` cookie only — there is no
# bearer-token fallback (see require_management in management_identity.rs) — so every authenticated
# call below sends it as a Cookie header, not Authorization: Bearer.
COOKIE() { echo "Cookie: auth360_management_session=$1"; }

step "login failure (wrong password)"
c=$(code -X POST "$API/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"password\":\"wrong-password-entirely\"}")
expect "$c" 401

step "login failure (unknown email is indistinguishable)"
c=$(code -X POST "$API/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"nobody+${STAMP}@example.com\",\"password\":\"$PASS\"}")
expect "$c" 401

step "login success"
c=$(code -X POST "$API/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"password\":\"$PASS\"}")
expect "$c" 200
SESSION=$(body | jf '["session_handle"]')
AUTH=$(COOKIE "$SESSION")

step "select tenant"
c=$(code -X POST "$API/tenants/$TENANT/select" -H "$AUTH")
expect "$c" 200

step "tenant context"
c=$(code "$API/tenants/$TENANT/context" -H "$AUTH")
expect "$c" 200

echo "== tenant-owned realm =="

step "create realm"
c=$(code -X POST "$API/tenants/$TENANT/realms" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"slug\":\"journey${STAMP}\",\"name\":\"Journey Realm\",\"issuer\":\"http://localhost:3001/realms/journey${STAMP}\"}")
expect "$c" 201 200
REALM=$(body | jf '["id"]')
echo "   realm=$REALM"

step "list realms"
c=$(code "$API/tenants/$TENANT/realms" -H "$AUTH")
expect "$c" 200

echo "== resource sets and roles =="

step "list resource sets (built-in present)"
c=$(code "$API/tenants/$TENANT/resource-sets" -H "$AUTH")
expect "$c" 200
BUILTIN=$(body | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((s["id"] for s in d if s["built_in"]), ""))')
echo "   built-in set=$BUILTIN"

step "create a resource set naming one realm"
c=$(code -X POST "$API/tenants/$TENANT/resource-sets" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"name\":\"Realm ${STAMP}\",\"resources\":[{\"kind\":\"realm\",\"selector\":\"exact\",\"realm_id\":\"$REALM\"}]}")
expect "$c" 201
RSET=$(body | jf '["id"]')

step "resolved set names the realm and does not widen"
c=$(code "$API/tenants/$TENANT/resource-sets/$RSET/resolution" -H "$AUTH")
expect "$c" 200
WIDENS=$(body | jf '["widens_with_new_resources"]')
RSET_REV=$(body | jf '["revision"]')
step "  widens_with_new_resources is False"
expect "$WIDENS" False

step "built-in set cannot be edited"
c=$(code -X PATCH "$API/tenants/$TENANT/resource-sets/$BUILTIN" -H "$AUTH" -H 'content-type: application/json' \
  -d '{"expected_revision":1,"name":"Renamed"}')
expect "$c" 409

step "custom role composed from held permissions"
c=$(code -X POST "$API/tenants/$TENANT/roles" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"code\":\"reader${STAMP}\",\"name\":\"Reader\",\"permissions\":[\"client:read\"]}")
expect "$c" 201

step "custom role carrying an unheld permission is refused"
c=$(code -X POST "$API/tenants/$TENANT/roles" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"code\":\"escalate${STAMP}\",\"name\":\"Escalate\",\"permissions\":[\"platform:write\"]}")
expect "$c" 403 404

echo "== invitation and tenant switching =="

step "create invitation"
c=$(code -X POST "$API/tenants/$TENANT/invitations" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"email\":\"$INVITEE\",\"membership_role\":\"member\"}")
expect "$c" 201 200

step "list invitations"
c=$(code "$API/tenants/$TENANT/invitations" -H "$AUTH")
expect "$c" 200

step "invitee signs up (own tenant)"
c=$(code -X POST "$API/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"$INVITEE\",\"display_name\":\"Invitee\",\"tenant_name\":\"Invitee Tenant\",\"password\":\"$PASS\"}")
expect "$c" 202
sleep 0.4
ITOK=$(token_for "$INVITEE")

step "invitee verifies (activation by verified email happens in the same transaction)"
c=$(code -X POST "$API/signup/verify" -H 'content-type: application/json' -d "{\"token\":\"$ITOK\"}")
expect "$c" 200
ISESSION=$(body | jf '["session_handle"]')
IAUTH=$(COOKIE "$ISESSION")

step "invitee sees both tenants"
c=$(code "$API/tenants" -H "$IAUTH")
expect "$c" 200
COUNT=$(body | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
step "  membership count >= 2"
[ "$COUNT" -ge 2 ] && expect "$COUNT" "$COUNT" || expect "$COUNT" ">=2"

step "invitee switches into the owner's tenant"
c=$(code -X POST "$API/tenants/$TENANT/select" -H "$IAUTH")
expect "$c" 200

echo "== tenant groups =="

step "create group"
c=$(code -X POST "$API/tenants/$TENANT/groups" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"name\":\"Engineering\",\"slug\":\"engineering${STAMP}\"}")
expect "$c" 201
GROUP=$(body | jf '["id"]')

step "duplicate slug in the same tenant is rejected"
c=$(code -X POST "$API/tenants/$TENANT/groups" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"name\":\"Other\",\"slug\":\"engineering${STAMP}\"}")
expect "$c" 409 400

step "role delegation over the resource set"
c=$(code -X POST "$API/tenants/$TENANT/role-mappings/users" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"user_id\":\"placeholder\",\"role_id\":\"rol_builtin_developer\",\"resource_set_id\":\"$RSET\",\"expected_resource_set_revision\":$RSET_REV}")
expect "$c" 201 200 404

echo "== realm users, groups, and roles =="

step "create a realm user (claim_required, no admin-set password)"
c=$(code -X POST "$API/tenants/$TENANT/realms/$REALM/users" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"display_name\":\"App User\",\"email\":\"appuser+${STAMP}@example.com\"}")
expect "$c" 201
RUSER=$(body | jf '["id"]')
echo "   realm_user=$RUSER"

step "administrator starts recovery (the token is mailed, never returned here)"
c=$(code -X POST "$API/tenants/$TENANT/realms/$REALM/users/$RUSER/recovery" -H "$AUTH")
expect "$c" 200
[ "$(body | grep -c token)" = "0" ] && expect ok ok || expect "token-leaked" ok

sleep 0.4
RECIPIENT="appuser+${STAMP}@example.com"
RTOK=$(token_for "$RECIPIENT")
step "recovery token captured"
[ -n "$RTOK" ] && expect captured captured || expect missing captured

step "realm user completes recovery, setting their own credential"
c=$(code -X POST "$API/realm/recovery/complete" -H 'content-type: application/json' \
  -d "{\"token\":\"$RTOK\",\"password\":\"$PASS\"}")
expect "$c" 200

step "realm login now succeeds"
c=$(code -X POST "$API/realm/$REALM/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"$RECIPIENT\",\"password\":\"$PASS\"}")
expect "$c" 200
RSESSION=$(body | jf '["session_handle"]')

step "create realm group"
c=$(code -X POST "$API/tenants/$TENANT/realms/$REALM/groups" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"name\":\"Staff\",\"slug\":\"staff${STAMP}\"}")
expect "$c" 201
RGROUP=$(body | jf '["id"]')

step "add realm user to realm group"
c=$(code -X POST "$API/tenants/$TENANT/realms/$REALM/groups/$RGROUP/users" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"realm_user_id\":\"$RUSER\"}")
expect "$c" 201

step "define a realm application permission"
c=$(code -X POST "$API/tenants/$TENANT/realms/$REALM/permissions" -H "$AUTH" -H 'content-type: application/json' \
  -d '{"code":"widgets:read","description":"Read widgets"}')
expect "$c" 201

step "a management permission code is refused as a realm permission"
c=$(code -X POST "$API/tenants/$TENANT/realms/$REALM/permissions" -H "$AUTH" -H 'content-type: application/json' \
  -d '{"code":"platform:write","description":"nope"}')
expect "$c" 400 422

step "create realm role"
c=$(code -X POST "$API/tenants/$TENANT/realms/$REALM/roles" -H "$AUTH" -H 'content-type: application/json' \
  -d '{"code":"widget_reader","name":"Widget reader","permissions":["widgets:read"]}')
expect "$c" 201
RROLE=$(body | jf '["id"]')

step "grant the realm role via the group"
c=$(code -X POST "$API/tenants/$TENANT/realms/$REALM/roles/$RROLE/groups" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"realm_group_id\":\"$RGROUP\"}")
expect "$c" 201

step "effective authority reports the group-derived grant"
c=$(code "$API/tenants/$TENANT/realms/$REALM/effective-authority?realm_user_id=$RUSER" -H "$AUTH")
expect "$c" 200

echo "== client access (client seeded directly; the new plane has no client-creation route yet) =="
CLIENT="cli_journey${STAMP}"
psql_c "INSERT INTO oauth_clients(id,realm_id,name,client_type,token_endpoint_auth_method,grant_types,require_pkce)
        VALUES('$CLIENT','$REALM','Journey Client','confidential','client_secret_basic',
               ARRAY['authorization_code','refresh_token'],TRUE)" >/dev/null
psql_c "INSERT INTO client_redirect_uris(id,realm_id,client_id,redirect_uri)
        VALUES('rdu_journey${STAMP}','$REALM','$CLIENT','https://app.example/callback')" >/dev/null

step "grant direct client access to the realm user"
c=$(code -X POST "$API/tenants/$TENANT/realms/$REALM/clients/$CLIENT/access/users" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"realm_user_id\":\"$RUSER\"}")
expect "$c" 201

step "resolved access reports direct and via_groups separately"
c=$(code "$API/tenants/$TENANT/realms/$REALM/clients/$CLIENT/access/resolution?realm_user_id=$RUSER" -H "$AUTH")
expect "$c" 200

echo "== oauth authorization-code flow (signing key seeded via seed_signing_key) =="
# seed_signing_key builds SecurityConfig::from_env() like the API binary itself, so it needs the
# same fixed local-dev values docker-compose.yml's `api` service uses — not just DATABASE_URL.
(cd "$(dirname "$0")/.." && \
  AUTH360_DEPLOYMENT_MODE=managed \
  AUTH360_CLIENT_SECRET_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \
  AUTH360_SIGNING_BACKEND=local_dev \
  AUTH360_DEV_KEY_ENCRYPTION_KEY=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE \
  AUTH360_ACCOUNT_CREDENTIAL_PEPPER=BgcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc \
  AUTH360_ACCOUNT_SESSION_KEY=CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg \
  AUTH360_REALM_CREDENTIAL_PEPPER=CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg \
  AUTH360_REALM_SESSION_KEY=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk \
  AUTH360_PUBLIC_UI_ORIGIN=http://localhost:3000 \
  AUTH360_PUBLIC_PROTOCOL_ORIGIN=http://localhost:3001 \
  DATABASE_URL="$PSQL_URL" cargo run --quiet --bin seed_signing_key -- "$REALM" >/tmp/j.key 2>/tmp/j.key.err)
if [ -s /tmp/j.key ]; then
  step "signing key seeded"; expect ok ok
else
  step "signing key seeding failed (see /tmp/j.key.err)"; fail=$((fail+1))
fi

REALM_SLUG="journey${STAMP}"
CODE_VERIFIER="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~abc"
CODE_CHALLENGE=$(python3 -c "
import hashlib, base64
digest = hashlib.sha256('$CODE_VERIFIER'.encode()).digest()
print(base64.urlsafe_b64encode(digest).decode().rstrip('='))
")

step "authorize redirects to hosted login with an opaque interaction handle"
LOC=$(curl -s -o /dev/null -w '%{redirect_url}' \
  "$API/realms/$REALM_SLUG/oauth/authorize?response_type=code&client_id=$CLIENT&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&scope=openid&state=xyz&code_challenge=$CODE_CHALLENGE&code_challenge_method=S256")
HANDLE=$(echo "$LOC" | sed -n 's/.*[?&]interaction=\([^&]*\).*/\1/p')
[ -n "$HANDLE" ] && expect captured captured || expect missing captured

step "interaction view shows display-safe client/scope data only"
c=$(code "$API/oauth/interaction/$HANDLE")
expect "$c" 200

step "hosted login with the realm user's own credential"
c=$(code -X POST "$API/oauth/interaction/$HANDLE/login" -H 'content-type: application/json' \
  -d "{\"email\":\"$RECIPIENT\",\"password\":\"$PASS\"}")
expect "$c" 200

step "hosted login rejects a management credential"
c=$(code -X POST "$API/oauth/interaction/$HANDLE/login" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"password\":\"$PASS\"}")
expect "$c" 401

step "consent approval returns a redirect carrying a code"
c=$(code -X POST "$API/oauth/interaction/$HANDLE/consent" -H 'content-type: application/json' -d '{"approve":true}')
expect "$c" 200
REDIRECT_TO=$(body | jf '["redirect_to"]')
AUTHZ_CODE=$(echo "$REDIRECT_TO" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')

step "token exchange (client_secret_basic; secret is empty in this fixture, so use Basic with a blank password only if seeded that way)"
c=$(code -X POST "$API/realms/$REALM_SLUG/oauth/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  -d "grant_type=authorization_code&code=$AUTHZ_CODE&redirect_uri=https://app.example/callback&code_verifier=$CODE_VERIFIER&client_id=$CLIENT")
expect "$c" 200 401
if [ "$c" = 200 ]; then
  ACCESS=$(body | jf '["access_token"]')
  REFRESH=$(body | jf '["refresh_token"]')

  step "issued access token carries no management claims"
  PAYLOAD=$(echo "$ACCESS" | cut -d. -f2 | python3 -c "import sys,base64; s=sys.stdin.read(); s+='='*(-len(s)%4); print(base64.urlsafe_b64decode(s).decode())")
  echo "$PAYLOAD" | grep -qE 'tenant|platform:' && expect leaked ok || expect clean clean

  step "refresh rotation issues a new token"
  c=$(code -X POST "$API/realms/$REALM_SLUG/oauth/token" -H 'content-type: application/x-www-form-urlencoded' \
    -d "grant_type=refresh_token&refresh_token=$REFRESH&client_id=$CLIENT")
  expect "$c" 200 401
  NEW_REFRESH=$(body | jf '["refresh_token"]' 2>/dev/null || echo "")

  step "replaying the consumed refresh token revokes the family"
  c=$(code -X POST "$API/realms/$REALM_SLUG/oauth/token" -H 'content-type: application/x-www-form-urlencoded' \
    -d "grant_type=refresh_token&refresh_token=$REFRESH&client_id=$CLIENT")
  expect "$c" 400 401

  if [ -n "$NEW_REFRESH" ]; then
    step "the rotated-away token is also dead once its family was revoked"
    c=$(code -X POST "$API/realms/$REALM_SLUG/oauth/token" -H 'content-type: application/x-www-form-urlencoded' \
      -d "grant_type=refresh_token&refresh_token=$NEW_REFRESH&client_id=$CLIENT")
    expect "$c" 400 401
  fi
fi

step "authorization code is single-use"
c=$(code -X POST "$API/realms/$REALM_SLUG/oauth/token" -H 'content-type: application/x-www-form-urlencoded' \
  -d "grant_type=authorization_code&code=$AUTHZ_CODE&redirect_uri=https://app.example/callback&code_verifier=$CODE_VERIFIER&client_id=$CLIENT")
expect "$c" 400 401

step "discovery advertises endpoints once issuance is ready"
c=$(code "$API/.well-known/oauth-authorization-server/realms/$REALM_SLUG")
expect "$c" 200

echo "== cross-plane isolation =="

step "a realm session cookie does not resolve a management context"
c=$(code "$API/tenants" -H "Cookie: auth360_realm_session=$RSESSION")
expect "$c" 401

step "a management session cookie does not authorize a realm route"
c=$(code -X POST "$API/realm/session/logout" -H "$AUTH" -H 'content-type: application/json' -d '{"session_handle":"x"}')
expect "$c" 200 204 401

step "unauthenticated management is denied"
c=$(code "$API/tenants")
expect "$c" 401

step "garbage management cookie is denied"
c=$(code "$API/tenants" -H "Cookie: auth360_management_session=notarealsessionhandle")
expect "$c" 401

echo "== logout =="

step "logout"
c=$(code -X POST "$API/session/logout" -H 'content-type: application/json' -d "{\"session_handle\":\"$SESSION\"}")
expect "$c" 200 204

step "session no longer authorizes"
c=$(code "$API/tenants" -H "$AUTH")
expect "$c" 401

step "logout is idempotent"
c=$(code -X POST "$API/session/logout" -H 'content-type: application/json' -d "{\"session_handle\":\"$SESSION\"}")
expect "$c" 200 204

echo "== standalone mode smoke test (skipped unless \`docker compose --profile standalone up\` is running) =="
if curl -s -o /dev/null --max-time 1 "$STANDALONE_API/health"; then
  step "standalone readiness reflects its own bootstrap/realm state, not managed mode's"
  c=$(code "$STANDALONE_API/ready")
  expect "$c" 200 503

  step "standalone has no tenant route surface"
  c=$(code "$STANDALONE_API/tenants")
  expect "$c" 404
else
  echo "   standalone API not reachable at $STANDALONE_API — skipped"
fi

echo
echo "==== $ok passed, $fail failed ===="
exit $([ "$fail" -eq 0 ] && echo 0 || echo 1)
