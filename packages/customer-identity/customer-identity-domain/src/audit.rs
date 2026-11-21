//! Safe administration audit attribution; no arbitrary secret-bearing payloads.
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};

/// Origin of an administrative security mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdministrativeActor {
    /// Authenticated deployment administrator.
    Administrator(IdentityId),
    /// Explicit out-of-band operator recovery.
    Operator,
    /// One-time installation bootstrap.
    Bootstrap,
}
/// Allowlisted categories recorded in the same transaction as the mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdministrationAction {
    /// Directory created with an immutable issuer.
    DirectoryCreated,
    /// Directory display/settings changed.
    DirectoryUpdated,
    /// Online authority suspended.
    DirectoryDisabled,
    /// Online authority restored.
    DirectoryEnabled,
    /// Directory permanently retired.
    DirectoryRetired,
    /// Administrator bootstrapped or invited.
    AdministratorCreated,
    /// Explicit authority changed.
    AdministratorGrantChanged,
    /// Operator completed recovery.
    AdministratorRecovered,
}
/// Safe atomic audit intent; adapters assign durable event IDs and timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdministrationAudit {
    /// Exact actor without cross-plane joins.
    pub actor: AdministrativeActor,
    /// Directory scope, or deployment scope when absent.
    pub directory_id: Option<IdentityDirectoryId>,
    /// Allowlisted event category.
    pub action: AdministrationAction,
    /// Resulting entity revision.
    pub revision: u64,
}
