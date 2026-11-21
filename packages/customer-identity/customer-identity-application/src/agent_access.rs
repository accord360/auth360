//! Customer-owned consent management, separate from granting and executing access.
use crate::administration::AdministrationError;
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Credential-free immutable consent summary.
pub struct AgentAccess {
    /// Consent selector, not authority.
    pub id: IdentityId,
    /// Registered agent's display name.
    pub name: String,
    /// Connected service's display name.
    pub service: String,
    /// Verified upstream account subject.
    pub account_subject: String,
    /// Fixed permitted action.
    pub action: String,
    /// Current effective state.
    pub status: String,
    /// Exclusive consent expiry, Unix seconds.
    pub expires_at: i64,
    /// Maximum admitted calls.
    pub call_limit: u32,
    /// Calls consumed, including failed admitted requests.
    pub admitted_calls: u32,
    /// Most recent safe execution outcome, if any.
    pub last_outcome: Option<String>,
}
/// Owners may inspect and revoke; no manual grant-creation operation is exposed.
pub trait AgentAccessManagement: Send + Sync {
    /// Returns a bounded owned page, excluding any other customer's records.
    fn agent_access(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<AgentAccess>, AdministrationError>> + Send;
    /// Reads one owned record without exposing foreign existence.
    fn agent_access_detail(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        id: IdentityId,
    ) -> impl Future<Output = Result<AgentAccess, AdministrationError>> + Send;
    /// Revokes immediately under the same ordering lock used by final admission.
    fn revoke_agent_access(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        id: IdentityId,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
