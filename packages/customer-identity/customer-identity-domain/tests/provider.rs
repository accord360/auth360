//! Provider identities reject tenant wildcards and require an explicit local exception.
use customer_identity_domain::provider::ProviderRegistration;
#[test]
fn exact_provider_and_tenant_policies() {
    let mut provider = ProviderRegistration {
        name: "Provider".into(),
        kind: "google".into(),
        issuer: "https://accounts.google.com".into(),
        client_id: "client".into(),
    };
    assert!(provider.validate(None));
    provider.issuer = "https://accounts.google.com.attacker.test".into();
    assert!(!provider.validate(None));
    provider.kind = "microsoft".into();
    for tenant in ["common", "organizations", "consumers", "not-a-tenant"] {
        provider.issuer = format!("https://login.microsoftonline.com/{tenant}/v2.0");
        assert!(!provider.validate(None));
    }
    provider.issuer =
        "https://login.microsoftonline.com/12345678-1234-1234-1234-123456789abc/v2.0".into();
    assert!(provider.validate(None));
    provider.kind = "oidc".into();
    for issuer in [
        "https://user:password@example.test",
        "https://example.test?token=secret",
        "https://example.test/#fragment",
        "http://127.0.0.1:12345",
    ] {
        provider.issuer = issuer.into();
        assert!(!provider.validate(None));
    }
    assert!(provider.validate(Some("http://127.0.0.1:12345")));
    assert!(!provider.validate(Some("http://127.0.0.1:12346")));
}
