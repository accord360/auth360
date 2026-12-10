# Design

## Context
The one-time handoff is already consumed or expired. Customer Identity already has management-purpose recovery challenges for active administrators, including must_rotate_credential=true. Recovery installs a fresh verifier, clears forced rotation, revokes sessions and consumes outstanding proofs atomically. Platform membership supplies no product authority.

## Decisions
Keep the API and database unchanged. The platform BFF reads the authorized paginated deployment projection, matches the requested deployment, and uses persisted ui_origin plus ui_base_path. Validate HTTP(S), canonical origin and safe path segments; allow HTTP only on loopback. Never use request host, form redirects or a platform-auth address. Resolve navigation before revealing the password; metadata failure omits links with refresh/operator guidance without losing an otherwise available password.

Both success and unavailable pages show native administrator login/recovery links. Recovery remains an independent product form with no identifier prefill, no platform token forwarding and no automatic session. Existing sealed proof cookies, CSRF, no-store and forced rotation remain intact. The hosted form explains eligibility, configured delivery and operator verification, and always offers return to administrator sign-in.

## Alternatives
A new platform credential-reset endpoint would cross authority boundaries and is rejected. Regenerating bootstrap secrets could overwrite initialized credentials and is rejected. Account-specific eligibility lookup would expose account existence and is unnecessary.

## Risks and validation
Runtime status cannot prove mail deliverability or inbox access. Copy remains conditional; missing delivery/inbox access requires the existing restricted offline operator procedure. Test mounted and root origins, missing/untrusted metadata, repeat handoff, native recovery proof handling, English/Hindi parity and never-rotated recovery. No new dependencies, migrations or production rollout action.
