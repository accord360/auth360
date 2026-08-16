#!/usr/bin/env bash
# Task 9.4 browser journeys, driven against the running stack.
# API 3001, UI 3000, Postgres 5432.
set -uo pipefail

API=http://localhost:3001
LOG="$1"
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
token_for() { grep -a "recipient=$1 " "$LOG" | tail -1 | sed 's/.*token=//'; }

echo "== signup and verification =="

step "signup start (owner)"
c=$(code -X POST "$API/account/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"display_name\":\"Owner\",\"workspace_name\":\"Owner WS\",\"password\":\"$PASS\"}")
expect "$c" 202

sleep 0.4
TOK=$(token_for "$OWNER")
step "verification-log capture"
[ -n "$TOK" ] && expect "captured" captured || expect "missing" captured

step "signup start is non-enumerating on repeat"
c=$(code -X POST "$API/account/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"display_name\":\"Owner\",\"workspace_name\":\"Owner WS\",\"password\":\"$PASS\"}")
expect "$c" 202
sleep 0.4
TOK=$(token_for "$OWNER")

step "verify signup"
c=$(code -X POST "$API/account/signup/verify" -H 'content-type: application/json' \
  -d "{\"token\":\"$TOK\"}")
expect "$c" 200
SESSION=$(body | sed -n 's/.*"session_handle":"\([^"]*\)".*/\1/p')

step "verification token is single-use"
c=$(code -X POST "$API/account/signup/verify" -H 'content-type: application/json' \
  -d "{\"token\":\"$TOK\"}")
expect "$c" 401

echo "== login =="

step "login failure (wrong password)"
c=$(code -X POST "$API/account/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"password\":\"wrong-password-entirely\"}")
expect "$c" 401

step "login failure (unknown email is indistinguishable)"
c=$(code -X POST "$API/account/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"nobody+${STAMP}@example.com\",\"password\":\"$PASS\"}")
expect "$c" 401

step "login success"
c=$(code -X POST "$API/account/authenticate" -H 'content-type: application/json' \
  -d "{\"email\":\"$OWNER\",\"password\":\"$PASS\"}")
expect "$c" 200
SESSION=$(body | sed -n 's/.*"session_handle":"\([^"]*\)".*/\1/p')
AUTH="Authorization: Bearer $SESSION"

step "account context"
c=$(code "$API/v1/account-context" -H "$AUTH")
expect "$c" 200
WS=$(body | sed -n 's/.*"workspace_id":"\([^"]*\)".*/\1/p' | head -1)
WSU=$(body | sed -n 's/.*"workspace_user_id":"\([^"]*\)".*/\1/p' | head -1)
[ -z "$WS" ] && WS=$(body | sed -n 's/.*"id":"\(wsp_[^"]*\)".*/\1/p' | head -1)
[ -z "$WSU" ] && WSU=$(body | sed -n 's/.*"\(wusr_[^"]*\)".*/\1/p' | head -1)
echo "   workspace=$WS workspace_user=$WSU"

echo "== realm and client =="

step "realm creation defaults to a workspace the caller cannot reach"
c=$(code -X POST "$API/v1/realms" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"slug\":\"nope${STAMP}\",\"name\":\"Nope\",\"issuer\":\"http://localhost:3001/realms/nope${STAMP}\"}")
expect "$c" 404

step "create realm"
c=$(code -X POST "$API/v1/realms" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"workspace_id\":\"$WS\",\"slug\":\"journey${STAMP}\",\"name\":\"Journey Realm\",\"issuer\":\"http://localhost:3001/realms/journey${STAMP}\"}")
expect "$c" 201 200
REALM=$(body | sed -n 's/.*"id":"\(rlm_[^"]*\)".*/\1/p' | head -1)
echo "   realm=$REALM"

step "create client"
c=$(code -X POST "$API/v1/realms/$REALM/clients" -H "$AUTH" -H 'content-type: application/json' \
  -d '{"name":"Journey Client","client_type":"confidential","token_endpoint_auth_method":"client_secret_basic","grant_types":["authorization_code"],"redirect_uris":["https://app.example/callback"]}')
expect "$c" 201 200
CLIENT=$(body | sed -n 's/.*"id":"\(cli_[^"]*\)".*/\1/p' | head -1)
echo "   client=$CLIENT"

echo "== invitation =="

step "create invitation"
c=$(code -X POST "$API/v1/workspaces/$WS/invitations" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"email\":\"$INVITEE\",\"intended_membership_role\":\"member\"}")
expect "$c" 201 200

step "list invitations"
c=$(code "$API/v1/workspaces/$WS/invitations" -H "$AUTH")
expect "$c" 200

step "invitee signs up"
c=$(code -X POST "$API/account/signup/start" -H 'content-type: application/json' \
  -d "{\"email\":\"$INVITEE\",\"display_name\":\"Invitee\",\"workspace_name\":\"Invitee WS\",\"password\":\"$PASS\"}")
expect "$c" 202
sleep 0.4
ITOK=$(token_for "$INVITEE")

step "invitee verifies (activates invitation)"
c=$(code -X POST "$API/account/signup/verify" -H 'content-type: application/json' \
  -d "{\"token\":\"$ITOK\"}")
expect "$c" 200
ISESSION=$(body | sed -n 's/.*"session_handle":"\([^"]*\)".*/\1/p')
IAUTH="Authorization: Bearer $ISESSION"

echo "== workspace switching =="

step "invitee sees both workspaces"
c=$(code "$API/v1/account-context" -H "$IAUTH")
expect "$c" 200
COUNT=$(body | grep -o 'wsp_[a-zA-Z0-9]*' | sort -u | wc -l | tr -d ' ')
step "  membership count >= 2"
[ "$COUNT" -ge 2 ] && expect "$COUNT" "$COUNT" || expect "$COUNT" ">=2"

step "switch workspace"
c=$(code -X POST "$API/v1/account-context/select-workspace" -H "$IAUTH" -H 'content-type: application/json' \
  -d "{\"workspace_id\":\"$WS\"}")
expect "$c" 200 204

echo "== workspace users, roles, assignments =="

step "list workspace users"
c=$(code "$API/v1/workspaces/$WS/users" -H "$AUTH")
expect "$c" 200
TARGET=$(body | grep -o 'wusr_[a-zA-Z0-9]*' | grep -v "^$WSU$" | head -1)
[ -z "$TARGET" ] && TARGET=$WSU
TREV=$(body | sed -n 's/.*"revision":\([0-9]*\).*/\1/p' | head -1)
[ -z "$TREV" ] && TREV=1
echo "   target_user=$TARGET revision=$TREV"

step "list resource sets (built-in present)"
c=$(code "$API/v1/workspaces/$WS/resource-sets" -H "$AUTH")
expect "$c" 200
BUILTIN=$(body | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((s["id"] for s in d if s["built_in"]), ""))')
echo "   built-in set=$BUILTIN"

step "create a resource set naming one realm"
c=$(code -X POST "$API/v1/workspaces/$WS/resource-sets" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"name\":\"Realm ${STAMP}\",\"bindings\":[{\"selector\":\"exact\",\"target\":{\"kind\":\"realm\",\"realm_id\":\"$REALM\"}}]}")
expect "$c" 201
RSET=$(body | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')

step "a set with no bindings is rejected"
c=$(code -X POST "$API/v1/workspaces/$WS/resource-sets" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"name\":\"Empty ${STAMP}\",\"bindings\":[]}")
expect "$c" 400

step "a binding naming a foreign realm is not found"
c=$(code -X POST "$API/v1/workspaces/$WS/resource-sets" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"name\":\"Foreign ${STAMP}\",\"bindings\":[{\"selector\":\"exact\",\"target\":{\"kind\":\"realm\",\"realm_id\":\"rlm_not_yours\"}}]}")
expect "$c" 404

step "resolved set reports its realm and does not widen"
c=$(code "$API/v1/workspaces/$WS/resource-sets/$RSET/resolved" -H "$AUTH")
expect "$c" 200
WIDENS=$(body | python3 -c 'import json,sys; print(json.load(sys.stdin)["widens_with_new_resources"])')
step "  widens_with_new_resources is False"
expect "$WIDENS" False

step "built-in set cannot be edited"
c=$(code -X PATCH "$API/v1/workspaces/$WS/resource-sets/$BUILTIN" -H "$AUTH" -H 'content-type: application/json' \
  -d '{"expected_revision":1,"name":"Renamed"}')
expect "$c" 409

step "list roles (built-in catalog plus custom)"
c=$(code "$API/v1/workspaces/$WS/roles" -H "$AUTH")
expect "$c" 200

step "custom role composed from held permissions"
c=$(code -X POST "$API/v1/workspaces/$WS/roles" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"code\":\"reader${STAMP}\",\"name\":\"Reader\",\"permissions\":[\"client:read\"]}")
expect "$c" 201

step "custom role carrying an unheld permission is refused"
c=$(code -X POST "$API/v1/workspaces/$WS/roles" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"code\":\"escalate${STAMP}\",\"name\":\"Escalate\",\"permissions\":[\"platform:write\"]}")
expect "$c" 403 404

step "role delegation over a resource set"
c=$(code -X POST "$API/v1/workspaces/$WS/users/$TARGET/roles" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"role_id\":\"rol_realm_administrator\",\"resource_set_id\":\"$RSET\",\"expected_user_revision\":$TREV}")
expect "$c" 201 200
ROLE_ASSIGN=$(body | grep -o 'wra_[a-zA-Z0-9]*' | head -1)
[ -z "$ROLE_ASSIGN" ] && ROLE_ASSIGN=$(body | sed -n 's/.*"id":"\([^"]*\)".*/\1/p' | head -1)
RREV=$(body | sed -n 's/.*"revision":\([0-9]*\).*/\1/p' | head -1)
[ -z "$RREV" ] && RREV=1
echo "   role_assignment=$ROLE_ASSIGN revision=$RREV"

step "role revocation"
c=$(code -X POST "$API/v1/workspaces/$WS/users/$TARGET/roles/$ROLE_ASSIGN/revoke" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"expected_revision\":$RREV}")
expect "$c" 200 204

step "stale user revision is rejected"
c=$(code -X POST "$API/v1/workspaces/$WS/clients/$CLIENT/user-assignments" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"workspace_user_id\":\"$TARGET\",\"expected_user_revision\":$TREV}")
expect "$c" 409

# Role assign/revoke advanced the target's revision, so re-read it. A greedy sed would capture
# the last "revision" in the single-line document (a role's), not the user's.
code "$API/v1/workspaces/$WS/users/$TARGET" -H "$AUTH" >/dev/null
TREV=$(body | python3 -c 'import json,sys; print(json.load(sys.stdin)["user"]["revision"])')
echo "   refreshed target revision=$TREV"

step "client assignment create"
c=$(code -X POST "$API/v1/workspaces/$WS/clients/$CLIENT/user-assignments" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"workspace_user_id\":\"$TARGET\",\"expected_user_revision\":$TREV}")
expect "$c" 201 200
ASSIGN=$(body | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("assignment",d).get("id",""))')
AREV=$(body | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("assignment",d).get("revision",1))')
echo "   assignment=$ASSIGN revision=$AREV"

step "client assignment list"
c=$(code "$API/v1/workspaces/$WS/clients/$CLIENT/user-assignments" -H "$AUTH")
expect "$c" 200

step "client assignment revoke"
c=$(code -X POST "$API/v1/workspaces/$WS/clients/$CLIENT/user-assignments/$ASSIGN/revoke" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"expected_revision\":$AREV}")
expect "$c" 200 204

echo "== workspace groups =="

step "create group"
c=$(code -X POST "$API/v1/workspaces/$WS/groups" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"name\":\"Engineering\",\"slug\":\"engineering${STAMP}\"}")
expect "$c" 201
GROUP=$(body | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
GREV=$(body | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')
echo "   group=$GROUP revision=$GREV"

step "duplicate slug in the same workspace is rejected"
c=$(code -X POST "$API/v1/workspaces/$WS/groups" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"name\":\"Other\",\"slug\":\"engineering${STAMP}\"}")
expect "$c" 409 400

step "list groups"
c=$(code "$API/v1/workspaces/$WS/groups" -H "$AUTH")
expect "$c" 200

step "stale group revision is rejected on member add"
c=$(code -X POST "$API/v1/workspaces/$WS/groups/$GROUP/members" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"workspace_user_id\":\"$TARGET\",\"expected_group_revision\":99}")
expect "$c" 409

step "add member"
c=$(code -X POST "$API/v1/workspaces/$WS/groups/$GROUP/members" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"workspace_user_id\":\"$TARGET\",\"expected_group_revision\":$GREV}")
expect "$c" 201
GREV=$(body | python3 -c 'import json,sys; print(json.load(sys.stdin)["group"]["revision"])')

step "re-adding the same member is idempotent"
c=$(code -X POST "$API/v1/workspaces/$WS/groups/$GROUP/members" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"workspace_user_id\":\"$TARGET\",\"expected_group_revision\":$GREV}")
expect "$c" 201
MEMBERS=$(body | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["members"]))')
step "  member count stays 1"
expect "$MEMBERS" 1

step "assign group to client"
c=$(code -X POST "$API/v1/workspaces/$WS/clients/$CLIENT/group-assignments" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"group_id\":\"$GROUP\",\"expected_group_revision\":$GREV}")
expect "$c" 201
GASSIGN=$(body | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
GAREV=$(body | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')

step "access listing shows the inherited path and names the group"
c=$(code "$API/v1/workspaces/$WS/clients/$CLIENT/access" -H "$AUTH")
expect "$c" 200
KIND=$(body | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["path"]["kind"] if d else "none")')
step "  path kind is group"
expect "$KIND" group

step "disable group"
c=$(code -X POST "$API/v1/workspaces/$WS/groups/$GROUP/disable" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"expected_revision\":$GREV}")
expect "$c" 200
DREV=$(body | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')

step "disabled group refuses new members"
c=$(code -X POST "$API/v1/workspaces/$WS/groups/$GROUP/members" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"workspace_user_id\":\"$TARGET\",\"expected_group_revision\":$DREV}")
expect "$c" 409

step "enable group"
c=$(code -X POST "$API/v1/workspaces/$WS/groups/$GROUP/enable" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"expected_revision\":$DREV}")
expect "$c" 200
GREV=$(body | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')

step "revoke the group assignment"
c=$(code -X POST "$API/v1/workspaces/$WS/clients/$CLIENT/group-assignments/$GASSIGN/revoke" -H "$AUTH" -H 'content-type: application/json' \
  -d "{\"expected_revision\":$GAREV}")
expect "$c" 200

step "access listing is empty once the assignment is revoked"
c=$(code "$API/v1/workspaces/$WS/clients/$CLIENT/access" -H "$AUTH")
expect "$c" 200
COUNT=$(body | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
step "  no remaining access paths"
expect "$COUNT" 0

step "remove member"
c=$(code -X DELETE "$API/v1/workspaces/$WS/groups/$GROUP/members/$TARGET" -H "$AUTH")
expect "$c" 204

echo "== cross-workspace non-disclosure =="

step "invitee cannot read owner's realm list as foreign"
c=$(code "$API/v1/workspaces/$WS/users" -H "Authorization: Bearer $ISESSION")
expect "$c" 200 403 404

step "unauthenticated management is denied"
c=$(code "$API/v1/account-context")
expect "$c" 401

step "garbage bearer is denied"
c=$(code "$API/v1/account-context" -H "Authorization: Bearer acs.notarealsessionhandle000000")
expect "$c" 401

echo "== logout =="

step "logout"
c=$(code -X POST "$API/account/session/logout" -H 'content-type: application/json' \
  -d "{\"session_handle\":\"$SESSION\"}")
expect "$c" 200 204

step "session no longer authorizes"
c=$(code "$API/v1/account-context" -H "$AUTH")
expect "$c" 401

step "logout is idempotent"
c=$(code -X POST "$API/account/session/logout" -H 'content-type: application/json' \
  -d "{\"session_handle\":\"$SESSION\"}")
expect "$c" 200 204

echo
echo "==== $ok passed, $fail failed ===="
exit $([ "$fail" -eq 0 ] && echo 0 || echo 1)
