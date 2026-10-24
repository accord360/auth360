//! Custody configuration fails closed before opening dependencies.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use customer_identity_adapters::{
    auth_config::AuthenticationConfig, signing_config::SigningConfig,
};
use std::collections::HashMap;
/// Independent deterministic test-only identity keys.
fn auth() -> AuthenticationConfig {
    AuthenticationConfig {
        admin_key: [1; 32],
        user_key: [2; 32],
        public_origin: "https://identity.example.test".into(),
        trusted_proxies: vec![],
    }
}
#[test]
fn signing_backend_requires_explicit_safe_custody() {
    let auth = auth();
    let mut values = HashMap::from([
        ("CUSTOMER_SIGNING_BACKEND", "local_dev".to_owned()),
        (
            "CUSTOMER_SIGNING_ENCRYPTION_KEY",
            URL_SAFE_NO_PAD.encode([5; 32]),
        ),
    ]);
    assert!(SigningConfig::parse(&|k| values.get(k).cloned(), Some(&auth)).is_err());
    values.insert("CUSTOMER_ENVIRONMENT", "local".into());
    assert!(
        SigningConfig::parse(&|k| values.get(k).cloned(), Some(&auth))
            .unwrap()
            .is_some()
    );
    values.insert(
        "CUSTOMER_SIGNING_ENCRYPTION_KEY",
        URL_SAFE_NO_PAD.encode([1; 32]),
    );
    assert!(SigningConfig::parse(&|k| values.get(k).cloned(), Some(&auth)).is_err());
    values.insert(
        "CUSTOMER_SIGNING_ENCRYPTION_KEY",
        URL_SAFE_NO_PAD.encode([5; 32]),
    );
    values.insert("CUSTOMER_KMS_REGION", "us-east-1".into());
    assert!(SigningConfig::parse(&|k| values.get(k).cloned(), Some(&auth)).is_err());
    values.remove("CUSTOMER_SIGNING_ENCRYPTION_KEY");
    values.insert("CUSTOMER_SIGNING_BACKEND", "aws_kms".into());
    values.insert(
        "CUSTOMER_KMS_WRAPPING_KEY",
        "arn:aws:kms:us-east-1:123456789012:key/wrapping".into(),
    );
    values.insert(
        "CUSTOMER_KMS_SIGNING_KEYS",
        "arn:aws:kms:us-east-1:123456789012:key/signing".into(),
    );
    assert!(
        SigningConfig::parse(&|k| values.get(k).cloned(), Some(&auth))
            .unwrap()
            .is_some()
    );
    values.insert(
        "CUSTOMER_KMS_SIGNING_KEYS",
        "arn:aws:kms:us-east-1:123456789012:alias/signing".into(),
    );
    assert!(SigningConfig::parse(&|k| values.get(k).cloned(), Some(&auth)).is_err());
}
#[test]
fn hostile_hosted_ui_origin_is_rejected() {
    let auth = auth();
    for origin in [
        "https://user:pass@example.test",
        "https://example.test/path",
        "https://example.test/?query=1",
        "https://example.test/#fragment",
        "http://remote.example.test",
    ] {
        let values = HashMap::from([
            ("CUSTOMER_SIGNING_BACKEND", "local_dev".into()),
            (
                "CUSTOMER_SIGNING_ENCRYPTION_KEY",
                URL_SAFE_NO_PAD.encode([5; 32]),
            ),
            ("CUSTOMER_ENVIRONMENT", "local".into()),
            ("CUSTOMER_AUTH_UI_ORIGIN", origin.into()),
        ]);
        assert!(SigningConfig::parse(&|k| values.get(k).cloned(), Some(&auth)).is_err());
    }
}
