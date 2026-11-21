//! Customer error mapping around the shared upstream OIDC verifier.
use customer_identity_application::administration::AdministrationError as Error;
pub(crate) use identity_core_adapters::provider_token::Claims;
/// Preserves the product's non-disclosing authentication error contract.
pub(crate) fn validate(
    token: &str,
    jwks: &serde_json::Value,
    issuer: &str,
    client: &str,
    nonce: &str,
) -> Result<Claims, Error> {
    identity_core_adapters::provider_token::validate(token, jwks, issuer, client, nonce)
        .map_err(|_| Error::Unauthenticated)
}
