//! Product-owned retirement orchestration; provider secrets never cross this port.
use crate::administration::{AdministrationError, AdministratorContext};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
/// The independently authorized configuration being retired.
#[derive(Clone, Copy)]
pub enum Target {
    /// Registered confidential backend and its owned OAuth client.
    Agent,
    /// Provider configuration, customer connections and protected cleanup.
    Connector,
}
/// Safe dependency summary and optimistic confirmation token.
pub struct DeletionPreview {
    /// Human-readable name of the retirement target.
    pub name: String,
    /// Current configuration revision required by confirmation.
    pub revision: u64,
    /// Opaque dependency snapshot used to reject stale confirmation.
    pub snapshot: String,
    /// Whether permanent retirement has already committed.
    pub retired: bool,
    /// Whether this target exclusively owns its related registration.
    pub owns_dependency: bool,
    /// Number of active application/provider bindings affected.
    pub agents: i64,
    /// Number of customer connections affected.
    pub connections: i64,
    /// Number of active provider authorizations affected.
    pub grants: i64,
    /// Protected upstream revocations waiting for an attempt.
    pub cleanup_pending: i64,
    /// Provider revocations whose outcome cannot be confirmed.
    pub cleanup_unconfirmed: i64,
    /// Connections whose provider has no supported revocation endpoint.
    pub cleanup_unsupported: i64,
}
/// Atomic local retirement with durable upstream cleanup.
pub trait Lifecycle: Send + Sync {
    /// Temporarily suspend new use without deleting provider connections or owned resources.
    fn disable_configuration(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        target: Target,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;

    /// Returns scoped dependencies without disclosing customer credentials.
    fn deletion_preview(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        target: Target,
    ) -> impl Future<Output = Result<DeletionPreview, AdministrationError>> + Send;
    /// Rechecks confirmation and atomically retires authority with durable audit.
    fn delete_configuration(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        target: Target,
        revision: u64,
        snapshot: String,
    ) -> impl Future<Output = Result<DeletionPreview, AdministrationError>> + Send;
}
