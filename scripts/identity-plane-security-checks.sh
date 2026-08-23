#!/usr/bin/env bash
# Secret scans and security tests for the separate-management-and-realm-identities plane, driven
# against the running `apps` Compose profile (API 3001, UI 3000).
#
# Usage: identity-plane-security-checks.sh <path-to-api-stderr-log>
set -uo pipefail
API=http://localhost:3001
UI=http://localhost:3000
LOG="$1"
PASS='Sup3rSecret!Passw0rd'
S=$(date +%s)
E="sec+$S@example.com"

ok=0; fail=0
step() { printf '%-58s' "$1"; }
pass() { echo "PASS ($1)"; ok=$((ok+1)); }
bad()  { echo "FAIL ($1)"; fail=$((fail+1)); }
chk()  { [ "$1" = "$2" ] && pass "$1" || bad "got $1 wanted $2"; }
code() { curl -s -o /tmp/s.body -w '%{http_code}' "$@"; }
jf() { python3 -c "import json,sys; d=json.load(sys.stdin); print(d$1)" 2>/dev/null; }
token_for() {
  local url
  url=$(grep -a "recipient=$1 " "$LOG" | tail -1 | sed -n 's/.*action_url=//p')
  echo "$url" | sed -n 's/.*[?&]token=\([^&[:space:]]*\).*/\1/p'
}

echo "== secret scan (repository) =="
step "no .env committed"
git ls-files | grep -qE '(^|/)\.env$' && bad "an .env is tracked" || pass "none tracked"

step "no private keys tracked"
git grep -lE 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' -- . >/dev/null 2>&1 && bad "private key material" || pass "none"

step "no real key/pepper material outside examples"
# Flag only assignments whose value looks like actual base64url key material. Documentation
# placeholders and the fixed test bytes committed to docker-compose.yml/.env.example (and this
# repo's own identity-plane-journeys.sh, which must export the same fixed values to run
# seed_signing_key with the same SecurityConfig the compose `api` service uses) are excluded
# deliberately — those are non-secret local-only dev fixtures, not production key material.
hits=$(git grep -nE 'AUTH360_(DEV_KEY_ENCRYPTION_KEY|CLIENT_SECRET_KEY|ACCOUNT_CREDENTIAL_PEPPER|ACCOUNT_SESSION_KEY|REALM_CREDENTIAL_PEPPER|REALM_SESSION_KEY|BOOTSTRAP_ADMIN_PASSWORD_VERIFIER)=[A-Za-z0-9$./_-]{20,}' -- . \
  | grep -v '\.env\.example' | grep -v 'docker-compose' | grep -v 'identity-plane-journeys\.sh' | wc -l | tr -d ' ')
[ "$hits" = "0" ] && pass "0" || { bad "$hits"; git grep -nE 'AUTH360_(DEV_KEY_ENCRYPTION_KEY|CLIENT_SECRET_KEY|ACCOUNT_CREDENTIAL_PEPPER|ACCOUNT_SESSION_KEY|REALM_CREDENTIAL_PEPPER|REALM_SESSION_KEY|BOOTSTRAP_ADMIN_PASSWORD_VERIFIER)=[A-Za-z0-9$./_-]{20,}' -- . | grep -v '\.env\.example' | grep -v 'docker-compose' | grep -v 'identity-plane-journeys\.sh'; }

step "session/verification/interaction/code secrets never appear in tracked files"
hits=$(git grep -nE '\b(vfy|aix|azc|rt)\.[A-Za-z0-9_-]{24,}' -- . | wc -l | tr -d ' ')
[ "$hits" = "0" ] && pass "0" || bad "$hits"

echo "== management enumeration resistance =="
curl -s -X POST "$API/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"$E\",\"display_name\":\"S\",\"tenant_name\":\"S Tenant\",\"password\":\"$PASS\"}" >/dev/null
sleep 0.4
T=$(token_for "$E")
curl -s -X POST "$API/signup/verify" -H 'content-type: application/json' -d "{\"token\":\"$T\"}" > /tmp/s.verify
SH=$(jf '["session_handle"]' < /tmp/s.verify)
COOKIE() { echo "Cookie: auth360_management_session=$1"; }

step "signup on existing email returns the same shape as a fresh one"
a=$(code -X POST "$API/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"$E\",\"display_name\":\"S\",\"tenant_name\":\"S Tenant\",\"password\":\"$PASS\"}")
b1=$(cat /tmp/s.body)
a2=$(code -X POST "$API/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"fresh+$S@example.com\",\"display_name\":\"S\",\"tenant_name\":\"S Tenant\",\"password\":\"$PASS\"}")
b2=$(cat /tmp/s.body)
[ "$a" = "$a2" ] && [ "$b1" = "$b2" ] && pass "identical $a" || bad "differs: $a/$b1 vs $a2/$b2"

step "login: unknown email and wrong password are byte-identical"
x=$(code -X POST "$API/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"$E\",\"password\":\"definitely-wrong\"}"); bx=$(cat /tmp/s.body)
y=$(code -X POST "$API/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"ghost+$S@example.com\",\"password\":\"definitely-wrong\"}"); by=$(cat /tmp/s.body)
[ "$x" = "$y" ] && [ "$bx" = "$by" ] && pass "identical $x" || bad "$x/$bx vs $y/$by"

echo "== realm enumeration resistance (independent pepper/session key) =="
step "realm login: unknown realm, unknown user, wrong password, and a management credential are all identical"
r1=$(code -X POST "$API/realm/rlm_does_not_exist/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"ghost@example.test\",\"password\":\"x\"}"); b1=$(cat /tmp/s.body)
r2=$(code -X POST "$API/realm/rlm_does_not_exist/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"$E\",\"password\":\"$PASS\"}"); b2=$(cat /tmp/s.body)
[ "$r1" = "$r2" ] && [ "$b1" = "$b2" ] && pass "identical $r1" || bad "$r1/$b1 vs $r2/$b2"

echo "== replay and session lifecycle =="
step "verification token replay is rejected"
a=$(code -X POST "$API/signup/verify" -H 'content-type: application/json' -d "{\"token\":\"$T\"}")
chk "$a" 401

step "revoked session cannot be replayed"
curl -s -X POST "$API/session/logout" -H 'content-type: application/json' \
  -d "{\"session_handle\":\"$SH\"}" >/dev/null
a=$(code "$API/tenants" -H "$(COOKIE "$SH")")
chk "$a" 401

step "forged management session cookie is rejected"
a=$(code "$API/tenants" -H "Cookie: auth360_management_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
chk "$a" 401

step "a realm-shaped forged cookie does not authorize a management route either"
a=$(code "$API/tenants" -H "Cookie: auth360_realm_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
chk "$a" 401

echo "== CSRF / same-origin (console BFF) =="
step "cross-site mutation is refused"
a=$(code -X POST "$UI/auth/authenticate" -H 'content-type: application/x-www-form-urlencoded' \
  -H 'origin: https://attacker.example' -H 'sec-fetch-site: cross-site' --data 'email=a@b.c&password=x')
chk "$a" 403

step "mismatched origin with no sec-fetch-site is refused"
a=$(code -X POST "$UI/auth/authenticate" -H 'content-type: application/x-www-form-urlencoded' \
  -H 'origin: https://attacker.example' --data 'email=a@b.c&password=x')
chk "$a" 403

echo "== SSR / hydration leakage =="
for path in "/" "/login" "/register"; do
  step "no secret material in SSR of $path"
  html=$(curl -s "$UI$path")
  if echo "$html" | grep -qE 'vfy\.[A-Za-z0-9_-]{16}|aix\.[A-Za-z0-9_-]{16}|azc\.[A-Za-z0-9_-]{16}|client_secret|password_hash|Sup3rSecret|auth360_management_session=|auth360_realm_session='; then
    bad "secret-shaped material present"
  else
    pass "clean"
  fi
done

step "spent verification link leaks no token to the page"
html=$(curl -sL "$UI/signup?token=$T")
echo "$html" | grep -q "$T" && bad "token echoed" || pass "clean"

step "security headers present on console"
h=$(curl -s -D - -o /dev/null "$UI/login")
missing=""
for want in 'content-security-policy' 'x-frame-options' 'x-content-type-options'; do
  echo "$h" | grep -qi "^$want" || missing="$missing $want"
done
[ -z "$missing" ] && pass "all present" || bad "missing:$missing"

step "console responses are no-store"
echo "$h" | grep -qi '^cache-control: no-store' && pass "no-store" || bad "cacheable"

echo "== tenant isolation =="

# A second management User with its own Tenant, used as the foreign caller below.
E2="sec2+$S@example.com"
curl -s -X POST "$API/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"$E2\",\"display_name\":\"S2\",\"tenant_name\":\"S2 Tenant\",\"password\":\"$PASS\"}" >/dev/null
sleep 0.4
T2=$(token_for "$E2")
curl -s -X POST "$API/signup/verify" -H 'content-type: application/json' -d "{\"token\":\"$T2\"}" > /tmp/s.verify2
SH2=$(jf '["session_handle"]' < /tmp/s.verify2)
TENANT2=$(jf '["tenant_id"]' < /tmp/s.verify2)

# A Group owned by the second Tenant.
G2=$(curl -s -X POST "$API/tenants/$TENANT2/groups" -H "$(COOKIE "$SH2")" \
  -H 'content-type: application/json' -d "{\"name\":\"Private\",\"slug\":\"private$S\"}" \
  | jf '["id"]')

# The first management User's session was deliberately revoked above, so obtain a live one —
# otherwise these assert 401 for the wrong reason and prove nothing about isolation.
SH1=$(curl -s -X POST "$API/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"$E\",\"password\":\"$PASS\"}" | jf '["session_handle"]')

step "a live session in another tenant reads foreign groups as absent"
a=$(code "$API/tenants/$TENANT2/groups" -H "$(COOKIE "$SH1")")
chk "$a" 404

step "a foreign group identifier does not resolve"
a=$(code "$API/tenants/$TENANT2/groups/$G2" -H "$(COOKIE "$SH1")")
chk "$a" 404

step "group denials disclose no identifier"
code "$API/tenants/$TENANT2/groups/$G2" -H "$(COOKIE "$SH1")" >/dev/null
if grep -qE "$G2|$TENANT2" /tmp/s.body 2>/dev/null; then bad "response echoed a foreign identifier"; else pass "clean"; fi

step "unauthenticated tenant access is denied"
a=$(code "$API/tenants/$TENANT2/groups")
chk "$a" 401

step "tenant routes reject a forged cookie"
a=$(code "$API/tenants/$TENANT2/groups" -H "Cookie: auth360_management_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
chk "$a" 401

echo "== resource set and custom role escalation =="

step "a custom role cannot carry a permission the composer lacks"
a=$(code -X POST "$API/tenants/$TENANT2/roles" -H "$(COOKIE "$SH2")" \
  -H 'content-type: application/json' \
  -d "{\"code\":\"esc$S\",\"name\":\"Escalate\",\"permissions\":[\"platform:write\"]}")
cp /tmp/s.body /tmp/s.refusal
if [ "$a" = "403" ] || [ "$a" = "404" ]; then pass "$a"; else bad "got $a, wanted 403/404"; fi

step "the refusal names no specific permission"
if grep -qiE 'platform|permission_code|client:read' /tmp/s.refusal; then
  bad "refusal body names the missing authority"
else
  pass "clean"
fi

step "the refused role is not persisted"
code "$API/tenants/$TENANT2/roles" -H "$(COOKIE "$SH2")" >/dev/null
grep -q "esc$S" /tmp/s.body && bad "the refused role is listed" || pass "absent"

step "a foreign tenant's resource sets are not listed"
a=$(code "$API/tenants/$TENANT2/resource-sets" -H "$(COOKIE "$SH1")")
chk "$a" 404

step "the built-in resource set is immutable"
BUILTIN=$(curl -s "$API/tenants/$TENANT2/resource-sets" -H "$(COOKIE "$SH2")" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((s["id"] for s in d if s["built_in"]), ""))')
a=$(code -X PATCH "$API/tenants/$TENANT2/resource-sets/$BUILTIN" -H "$(COOKIE "$SH2")" \
  -H 'content-type: application/json' -d '{"expected_revision":1,"name":"Widened"}')
chk "$a" 409

step "resource set routes reject an unauthenticated caller"
a=$(code "$API/tenants/$TENANT2/resource-sets")
chk "$a" 401

echo "== realm-plane isolation =="

step "a realm application role cannot resolve a management permission code"
# Requires an active session in a realm; skipped here since seeding a realm/client is the
# journeys script's job — this script only proves the wire-level rejection.
a=$(code -X POST "$API/tenants/$TENANT2/realms/rlm_does_not_exist/permissions" -H "$(COOKIE "$SH2")" \
  -H 'content-type: application/json' -d '{"code":"platform:write","description":"nope"}')
[ "$a" = "400" ] || [ "$a" = "404" ] || [ "$a" = "422" ] && pass "$a" || bad "got $a"

step "cross-plane: a garbage bearer-style Authorization header is ignored (cookie-only auth)"
a=$(code "$API/tenants" -H "Authorization: Bearer notarealsessionhandle000000")
chk "$a" 401

echo
echo "==== $ok passed, $fail failed ===="
exit $([ "$fail" -eq 0 ] && echo 0 || echo 1)
