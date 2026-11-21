//! Credential identifiers, ownership and lifecycle metadata.

use uuid::Uuid;

use crate::identity::IdentityRef;

/// Identifies credential metadata; this ID is not an authentication secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CredentialId(
    /// Stored credential record identifier.
    Uuid,
);

/// Construction and read-only access to credential identifiers.
impl CredentialId {
    /// Wraps an existing UUID without generating or looking up a credential.
    pub fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    /// Borrows the credential record's underlying UUID.
    pub fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

/// Lifecycle state of a credential, independent of its owner's eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialStatus {
    /// Eligible for verification, subject to owner state and authentication policy.
    Active,
    /// Must no longer be accepted for authentication.
    Revoked,
}

/// Credential ownership and lifecycle metadata, without password or verifier data.
///
/// This is an in-memory snapshot; persistent revocation requires a store update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Credential {
    /// Identifier of this credential record.
    id: CredentialId,
    /// Scoped identity to which this credential belongs.
    owner: IdentityRef,
    /// Current lifecycle state of this snapshot.
    status: CredentialStatus,
}

/// Creates credential metadata and applies its local lifecycle transition.
impl Credential {
    /// Creates active metadata without persisting or verifying the credential.
    pub fn new(id: CredentialId, owner: IdentityRef) -> Self {
        Self {
            id,
            owner,
            status: CredentialStatus::Active,
        }
    }

    /// Returns the non-secret credential identifier.
    pub fn id(&self) -> CredentialId {
        self.id
    }

    /// Returns the identity and scope owning this credential.
    pub fn owner(&self) -> IdentityRef {
        self.owner
    }

    /// Returns this snapshot's lifecycle state.
    pub fn status(&self) -> CredentialStatus {
        self.status
    }

    /// Checks credential status only; does not establish owner eligibility.
    pub fn is_active(&self) -> bool {
        self.status == CredentialStatus::Active
    }

    /// Marks this snapshot revoked; repeated calls leave it revoked.
    ///
    /// Does not revoke persisted records, sessions or other copies of this value.
    pub fn revoke(&mut self) {
        self.status = CredentialStatus::Revoked
    }
}

/// Tests credential ownership and local revocation behavior.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{IdentityId, IdentityScope};

    /// Builds a deterministic management identity for lifecycle tests.
    fn owner() -> IdentityRef {
        IdentityRef::new(
            IdentityId::from_uuid(Uuid::from_u128(1)),
            IdentityScope::Management,
        )
    }

    /// Verifies creation preserves identifiers and starts active.
    #[test]
    fn new_credential_is_active_and_preserves_ownership() {
        let id = CredentialId::from_uuid(Uuid::from_u128(2));
        let owner = owner();

        let credential = Credential::new(id, owner);

        assert_eq!(credential.id(), id);
        assert_eq!(credential.owner(), owner);
        assert_eq!(credential.status(), CredentialStatus::Active);
        assert!(credential.is_active());
    }

    /// Verifies revocation makes an active credential unusable.
    #[test]
    fn revoked_credential_is_inactive() {
        let mut credential = Credential::new(CredentialId::from_uuid(Uuid::from_u128(2)), owner());

        credential.revoke();

        assert_eq!(credential.status(), CredentialStatus::Revoked);
        assert!(!credential.is_active());
    }

    /// Verifies repeated revocation leaves the same revoked state.
    #[test]
    fn revoking_twice_keeps_credential_revoked() {
        let mut credential = Credential::new(CredentialId::from_uuid(Uuid::from_u128(2)), owner());

        credential.revoke();
        credential.revoke();

        assert_eq!(credential.status(), CredentialStatus::Revoked);
    }
}
