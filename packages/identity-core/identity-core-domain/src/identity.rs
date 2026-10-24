//! Typed account identifiers and deployment-local identity boundaries.

use uuid::Uuid;

/// Identifies an account within a scope; pair it with [`IdentityScope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityId(
    /// Underlying identifier; uniqueness is enforced by the owning store.
    Uuid,
);

/// Construction and read-only access to an account identifier.
impl IdentityId {
    /// Wraps a supplied UUID without generating it or checking record existence.
    pub fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    /// Borrows the underlying UUID without transferring ownership.
    pub fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

/// A deployment-local boundary separating management and application identities.
///
/// Callers must resolve scope from trusted context; it is not proof of authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdentityScope {
    /// The deployment's management identity plane, separate from application users.
    Management,
    /// Application identities isolated within one identity directory.
    Application {
        /// Directory to which all identity lookups must be restricted.
        directory_id: IdentityDirectoryId,
    },
}

/// Identifies an isolated authentication directory, not a business organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityDirectoryId(
    /// Underlying directory identifier local to the owning deployment.
    Uuid,
);

/// Construction and read-only access to a directory identifier.
impl IdentityDirectoryId {
    /// Wraps a supplied UUID without generating it or checking record existence.
    pub fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    /// Borrows the underlying UUID without transferring ownership.
    pub fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

/// An account identifier together with its identity boundary.
///
/// Equality includes scope. This reference contains no authentication evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityRef {
    /// Account identifier interpreted within `scope`.
    id: IdentityId,
    /// Boundary that owns the account.
    scope: IdentityScope,
}

/// Constructs and inspects a scoped account reference.
impl IdentityRef {
    /// Combines an ID and scope without checking existence or authenticating it.
    pub fn new(id: IdentityId, scope: IdentityScope) -> Self {
        Self { id, scope }
    }

    /// Returns the account ID; retain its scope when performing lookups.
    pub fn id(&self) -> IdentityId {
        self.id
    }

    /// Returns the boundary that must constrain operations on this identity.
    pub fn scope(&self) -> IdentityScope {
        self.scope
    }
}
