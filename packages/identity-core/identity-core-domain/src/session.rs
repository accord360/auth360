//! Session metadata and deterministic lifetime/revocation rules using Jiff.

use jiff::Timestamp;
use uuid::Uuid;

use crate::identity::IdentityRef;

/// Identifies a session record; possession of this ID does not authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(
    /// Underlying non-secret record identifier.
    Uuid,
);

/// Construction and inspection of session identifiers.
impl SessionId {
    /// Wraps a UUID without creating a token or checking storage.
    pub fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    /// Borrows the underlying UUID.
    pub fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

/// Failure to construct a session with a valid lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// Expiry is at or before creation.
    InvalidExpiry,
}

/// Formats lifetime errors without exposing account or secret data.
impl std::fmt::Display for SessionError {
    /// Writes the reason the lifetime is invalid.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidExpiry => {
                write!(f, "session expiry must be after creation")
            }
        }
    }
}

/// Supports standard error propagation for construction failures.
impl std::error::Error for SessionError {}

/// Authentication method captured by a session, without provider tokens or secrets.
/// Revisions must be compared against current persisted method and directory policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationEvidence {
    /// Existing password sessions retain their credential/security-revision checks.
    Password,
    /// A locally registered credential proved by a fresh user-verified assertion.
    /// Authentication time is the enclosing session's creation time; enrollment
    /// and restricted recovery authority cannot create this evidence themselves.
    Passkey {
        /// Directory-local public credential record.
        credential_id: Uuid,
        /// Credential generation verified before the atomic session commit.
        credential_revision: u64,
        /// Directory authentication-policy generation accepted during assertion.
        policy_revision: u64,
    },
    /// An external identity proved through a configured, currently trusted provider.
    External {
        /// Directory-local provider identifier.
        provider_id: Uuid,
        /// Directory-local linked identity identifier.
        link_id: Uuid,
        /// Provider configuration revision accepted during authentication.
        provider_revision: u64,
        /// Linked identity revision accepted during authentication.
        link_revision: u64,
        /// Directory authentication policy revision accepted during authentication.
        policy_revision: u64,
    },
}

/// A local session lifecycle snapshot belonging to a scoped identity.
///
/// This contains no bearer token and does not establish current identity
/// eligibility, persisted state, security revisions or product authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// Non-secret session record identifier.
    id: SessionId,
    /// Identity and scope owning the session.
    owner: IdentityRef,
    /// Inclusive start of the session lifetime.
    created_at: Timestamp,
    /// Exclusive end of the session lifetime.
    expires_at: Timestamp,
    /// Whether this snapshot has been explicitly revoked.
    revoked: bool,
    /// Method evidence captured at authentication time.
    evidence: AuthenticationEvidence,
}

/// Construction, lifetime evaluation and local revocation operations.
impl Session {
    /// Creates an unrevoked session without persisting it or authenticating.
    ///
    /// # Errors
    /// Returns [`SessionError::InvalidExpiry`] unless expiry is after creation.
    pub fn new(
        id: SessionId,
        owner: IdentityRef,
        created_at: Timestamp,
        expires_at: Timestamp,
    ) -> Result<Self, SessionError> {
        if expires_at <= created_at {
            return Err(SessionError::InvalidExpiry);
        }

        Ok(Self {
            id,
            owner,
            created_at,
            expires_at,
            revoked: false,
            evidence: AuthenticationEvidence::Password,
        })
    }

    /// Constructs a session with explicit method evidence; this does not authenticate.
    pub fn with_evidence(
        id: SessionId,
        owner: IdentityRef,
        created_at: Timestamp,
        expires_at: Timestamp,
        evidence: AuthenticationEvidence,
    ) -> Result<Self, SessionError> {
        let mut session = Self::new(id, owner, created_at, expires_at)?;
        session.evidence = evidence;
        Ok(session)
    }

    /// Returns the method and revisions captured at authentication time.
    pub fn evidence(&self) -> AuthenticationEvidence {
        self.evidence
    }

    /// Returns the record ID, not an authentication secret.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Returns the identity and scope owning this session.
    pub fn owner(&self) -> IdentityRef {
        self.owner
    }

    /// Returns the inclusive start of the valid time interval.
    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Returns the exclusive end of the valid time interval.
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// Reports revocation of this snapshot, without querying persisted state.
    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Reports expiry at or after `expires_at`, independently of revocation.
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }

    /// Accepts `[created_at, expires_at)` when unrevoked, using supplied time.
    ///
    /// Checks only this snapshot's lifecycle. Current identity eligibility,
    /// persisted state and authorization require separate checks.
    pub fn is_valid_at(&self, now: Timestamp) -> bool {
        !self.revoked && now >= self.created_at && !self.is_expired_at(now)
    }

    /// Revokes this snapshot idempotently; other copies and storage are unchanged.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }
}

/// Tests lifetime invariants and local revocation.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{IdentityId, IdentityScope};

    /// Parses a fixed timestamp, panicking on a malformed test fixture.
    fn timestamp(value: &str) -> Timestamp {
        value.parse().expect("valid test timestamp")
    }

    /// Creates a fixed-owner session with the requested lifetime.
    fn create_session(
        created_at: Timestamp,
        expires_at: Timestamp,
    ) -> Result<Session, SessionError> {
        Session::new(
            SessionId::from_uuid(Uuid::from_u128(1)),
            IdentityRef::new(
                IdentityId::from_uuid(Uuid::from_u128(2)),
                IdentityScope::Management,
            ),
            created_at,
            expires_at,
        )
    }

    /// Rejects zero-length and negative lifetimes.
    #[test]
    fn expiry_must_be_after_creation() {
        let created_at = timestamp("2026-01-01T10:00:00Z");

        for expires_at in [timestamp("2026-01-01T09:00:00Z"), created_at] {
            assert_eq!(
                create_session(created_at, expires_at),
                Err(SessionError::InvalidExpiry),
            );
        }
    }

    /// Checks inclusive creation and exclusive expiry boundaries.
    #[test]
    fn validity_includes_creation_but_excludes_expiry() {
        let created_at = timestamp("2026-01-01T10:00:00Z");
        let expires_at = timestamp("2026-01-01T11:00:00Z");
        let session = create_session(created_at, expires_at).unwrap();

        assert!(!session.is_valid_at(timestamp("2026-01-01T09:59:59Z")));
        assert!(session.is_valid_at(created_at));
        assert!(session.is_valid_at(timestamp("2026-01-01T10:59:59.999999999Z")));
        assert!(!session.is_valid_at(expires_at));
        assert!(session.is_expired_at(expires_at));
        assert!(!session.is_valid_at(timestamp("2026-01-01T11:00:01Z")));
    }

    /// Checks early revocation and repeated revocation behavior.
    #[test]
    fn revocation_invalidates_an_unexpired_session() {
        let created_at = timestamp("2026-01-01T10:00:00Z");
        let expires_at = timestamp("2026-01-01T11:00:00Z");
        let mut session = create_session(created_at, expires_at).unwrap();

        assert!(session.is_valid_at(created_at));

        session.revoke();

        assert!(session.is_revoked());
        assert!(!session.is_valid_at(created_at));

        session.revoke();

        assert!(session.is_revoked());
        assert!(!session.is_valid_at(created_at));
    }
}
