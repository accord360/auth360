//! Bootstrap rotation policy is independent of HTTP and PostgreSQL.
use customer_identity_application::bootstrap::{AdministratorOperation, initial_credential_allows};

/// Ordinary administration never follows possession of an unrotated bootstrap credential.
#[test]
fn initial_rotation_restricts_authority() {
    assert!(!initial_credential_allows(
        true,
        AdministratorOperation::Administer
    ));
    assert!(initial_credential_allows(
        true,
        AdministratorOperation::RotateCredential
    ));
    assert!(initial_credential_allows(
        true,
        AdministratorOperation::RecoverCredential
    ));
    assert!(initial_credential_allows(
        false,
        AdministratorOperation::Administer
    ));
}
