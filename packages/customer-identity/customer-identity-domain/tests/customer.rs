//! Customer lifecycle invariants do not depend on a database or HTTP transport.
use customer_identity_domain::customer::{
    CustomerStatus, normalize_identifier, validate_display_name,
};

/// Administrative lifecycle changes cannot create identifier ownership evidence.
#[test]
fn reactivation_preserves_verification_gate() {
    assert_eq!(
        CustomerStatus::Pending.suspend().reactivate(false),
        Ok(CustomerStatus::Pending)
    );
    assert_eq!(
        CustomerStatus::Active.suspend().reactivate(true),
        Ok(CustomerStatus::Active)
    );
    assert!(CustomerStatus::Pending.reactivate(true).is_err());
    assert!(CustomerStatus::Active.reactivate(true).is_err());
}

/// Profile and identifier bounds reject control characters without changing password handling.
#[test]
fn profile_and_identifier_validation() {
    assert_eq!(
        normalize_identifier(" Alice@Example.test ").unwrap(),
        "alice@example.test"
    );
    assert!(normalize_identifier("a\0@example.test").is_err());
    assert!(normalize_identifier(&"a".repeat(321)).is_err());
    assert!(validate_display_name("  ").is_err());
    assert!(validate_display_name("Alice\nAdmin").is_err());
    assert!(validate_display_name(&"a".repeat(201)).is_err());
    assert!(validate_display_name("Alice").is_ok());
}
