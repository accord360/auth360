## Why

Enterprise customers need their own identity providers, verified routing domains and enforced SSO rather than a single deployment-wide social-login choice. Federation must preserve Realm and management-plane boundaries and prevent domain ownership from becoming automatic authority.

## What Changes

- Add Organization-specific OIDC and SAML 2.0 service-provider federation, metadata and certificate rotation.
- Verify routing domains and bind enterprise login policy to the selected Organization and Client.
- Enforce SSO-only and assurance requirements without password/recovery bypass; configure management SSO independently.
- Provide provider/domain policy resource pages, connection tests and audited administrative recovery.
- Non-goals: Auth360 acting as a general-purpose SAML identity provider for arbitrary downstream SaaS products, domain ownership automatically granting membership, and replacing the OAuth issuer used by existing Clients.

## Capabilities

### New Capabilities

- `enterprise-federation`: Organization-specific enterprise federation and domain policy.

### Modified Capabilities

None. This introduces explicitly scoped capabilities without replacing existing identity or OAuth operations.

## Impact

- API/contracts: Add Realm Organization federation/domain/policy administration plus public SAML metadata and bound authentication callback/ACS routes. Add separately authorized global-management federation configuration. OIDC uses the prior provider flow; SAML produces a local authenticated-session continuation, not application tokens directly.
- Database: Add Organization federation bindings, verified-domain challenges, SAML metadata/certificate versions and expiring request/replay records. Management provider configuration remains distinct. All Realm-owned bindings carry composite context keys and revisions.
- Web: typed server functions and shared resource pages with safe SSR projections; administrative input never grants runtime access by itself.
- Deployment: additive migrations/configuration, explicit provider credentials and bounded workers where applicable; no third-party account or cloud resource is provisioned by creating this proposal.

## Delivery Order and Dependencies

Implement after [add-application-organizations](../add-application-organizations/proposal.md), [add-passkeys-and-mfa](../add-passkeys-and-mfa/proposal.md). Follow these delivery gates even when reviewing proposals together; the dashboard remains first.

## Code-state reconciliation — 2026-10-21

Blocked on application Organizations and passkeys/MFA, including their OIDC foundation. Production signing/custody exists; enterprise routing domains, SAML request/replay state and enforcement policies are not implemented.

Reviewed against commit `07eccbb`. See the implementation baseline in
[design.md](design.md) for concrete reuse boundaries. This is a planning review,
not runtime verification or completion of the unchecked implementation tasks.
