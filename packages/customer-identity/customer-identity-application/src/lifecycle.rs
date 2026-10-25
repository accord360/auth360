//! Product-owned retirement orchestration; provider secrets never cross this port.
use crate::administration::{AdministrationError, AdministratorContext};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
/// The independently authorized configuration being retired.
#[derive(Clone, Copy)]
pub enum Target {
    Agent,
    Connector,
}
/// Safe dependency summary and optimistic confirmation token.
pub struct DeletionPreview {
    pub name: String,
    pub revision: u64,
    pub snapshot: String,
    pub retired: bool,
    pub owns_dependency: bool,
    pub agents: i64,
    pub connections: i64,
    pub grants: i64,
    pub cleanup_pending: i64,
    pub cleanup_unconfirmed: i64,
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

    fn deletion_preview(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        target: Target,
    ) -> impl Future<Output = Result<DeletionPreview, AdministrationError>> + Send;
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
