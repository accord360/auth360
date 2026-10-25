# Implementation inventory and acceptance map

Status: implementation in progress. This inventory is not evidence that routes exist.
All paths are directory-scoped beneath `/v1`; protocol operations extend the
existing directory issuer endpoints. Secrets are write-only native form inputs.

| Boundary | Proposed operations | Required authority | Safe failures |
| --- | --- | --- | --- |
| Admin connectors | List/create/read/update/replace secret | connector read/write in directory | 404 foreign; 403 denied; 409 revision; 503 custody |
| Admin agents | List/create/read/update | agent read/write in directory plus existing client/scope subset | 400 unsupported client; 409 revision |
| Customer connections | List/read/start/reconnect/disconnect | current owned customer session; recent authentication to connect | 404 foreign; reconnect_required; provider_unavailable |
| Hosted OAuth | Existing authorize/attach/consent plus connector selection | exact client/callback, assignment, scope entitlement, browser proofs | invalid_request; access_denied |
| Provider callback | Single-use bounded transaction | independent state/PKCE/nonce and same browser/customer | sanitized failure; no local grant |
| Agent grants | List/read/revoke | owning customer session | 404 foreign; no admin impersonation |
| Agent executor | Execute; repeat operation key reads recorded outcome | online local delegated token, exact audience/client/sub/grant | delegation_denied; operation_conflict; reconnect_required; outcome_unknown |
| Demo runtime | Sign-in/connect/callback/run | own authenticated conversation and one-use state | expired task; wrong subject; cancelled |

State transitions: connection ready/reconnect-required/disabled/disconnected;
credential ready/refreshing/outcome-unknown/reconnect-required/disconnected;
execution admitted/succeeded/failed/outcome-unknown; upstream revocation
pending/confirmed/unconfirmed/unsupported. Local refresh and provider refresh
remain separate.

## Scenario coverage plan

The scenario index below maps every delta scenario to an acceptance boundary.
Automated cases require focused tests; live provider evidence requires operator
consent and is never inferred from deterministic fixtures.

### core-crypto-adapters

- Purpose substitution: core custody fixtures (local and KMS). Pending unless recorded in verification evidence.
- Existing protected records: core custody fixtures (local and KMS). Pending unless recorded in verification evidence.
- Separate product deployment: core custody fixtures (local and KMS). Pending unless recorded in verification evidence.
- Cross-product ciphertext substitution: core custody fixtures (local and KMS). Pending unless recorded in verification evidence.
- Compatibility fixtures: core custody fixtures (local and KMS). Pending unless recorded in verification evidence.

### customer-agent-delegation

- Authenticated agent: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Forged or unsuitable actor: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Create a grant: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Connection without delegation: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Invalid or stale consent: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Scoped successful use: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Cross-context access: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- State changes or exhausted budget: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Revoke then retry: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Concurrent revocation and execution: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Interrupted completion: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Duplicate execution request: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Connect Calendar from a conversation: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Reuse an existing connection: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Missing application authority: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Denied local consent: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Callback account mismatch: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Stale pending action: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Logout or delegation expiry: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Independent host reuse: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.
- Scope mapping changes: core contract and PostgreSQL OAuth/executor tests. Pending unless recorded in verification evidence.

### customer-agent-demo-experience

- Setup and consent: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- Reconnect or disabled configuration: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- Missing demo prerequisites: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- Administrator attempts customer execution: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- Allowed availability request: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- Unsupported or excessive operation: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- Forged demo invocation: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- Model attempts broader access: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- End-to-end capability demonstration: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- Feature unconfigured: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- Missing authorization during a conversation: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.
- Cancelled connection: production browser/demo tests; real-provider rehearsal where applicable. Pending unless recorded in verification evidence.

### customer-oauth-connection-vault

- Connect a service: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Denial or callback substitution: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Existing external sign-in: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Stored credential substitution: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Secret-bearing upstream response: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Untrusted destination: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Provider does not grant offline access: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Valid refresh: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Expired or revoked refresh credential: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Transient outage: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Concurrent callers: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Crash after provider rotation: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Disconnect during refresh: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Provider revocation unavailable: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Reconnect: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Missing or foreign connection: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Reuse without shared persistence: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.
- Product policy denial: PostgreSQL plus fake-provider lifecycle tests. Pending unless recorded in verification evidence.

### Explicit console UI scenarios

- First connector setup: native admin form, callback guidance and production browser journey; pending end-to-end verification.
- Updating a stored secret: `connector-form.test.tsx` verifies safe defaults, masked secret, native POST and no secret prefill; database write-only replacement and deployed browser check remain required.
- Missing infrastructure custody: API readiness/error and admin guidance browser test; pending.
- Agent configuration prerequisites: eligible-selector and denied-permission API/browser tests; pending.
- Customer manages existing access: owner-scoped PostgreSQL read assertions are in `vault_refresh_fencing_disconnect_and_owner_isolation`; revoke/reconnect/browser cases remain pending.
- Successful guided connection: independent demo browser and live-provider rehearsal; pending.
- Expired or denied authorization: fake-provider callback and demo browser tests; pending.

## Shared identity-core-ui acceptance
- Shared component generation and consumption: shadcn CLI configuration inspection, package export/import resolution and both consumer builds.
- Existing UI behavior after extraction: both UI unit suites, native credential SSR assertions and production browser checks; boundary scan rejects app/server/contract imports in the library.
