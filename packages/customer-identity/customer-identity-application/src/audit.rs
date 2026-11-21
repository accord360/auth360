//! Scoped audit reads expose event metadata without secret-bearing protocol inputs.
use crate::administration::{AdministrationError, AdministratorContext};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Sanitized immutable event projection.
pub struct AuditEvent {
    /// Unique event identity.
    pub id: IdentityId,
    /// Administrator, customer, protocol or federation attribution plane.
    pub plane: &'static str,
    /// Actor identity when authenticated; absence denotes a pre-authentication event.
    pub actor: Option<IdentityId>,
    /// Fixed server-selected action.
    pub action: String,
    /// Non-secret target selector.
    pub target: IdentityId,
    /// Unix occurrence timestamp.
    pub occurred_at_seconds: i64,
}
/// Exact-directory permission checks occur before any event projection.
pub trait AuditReader: Send + Sync {
    /// Bounded keyset listing by immutable event UUID, restricted to the selected directory.
    fn audit_events(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<AuditEvent>, AdministrationError>> + Send;
}
