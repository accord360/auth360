//! Administrative commands and narrow atomic persistence contracts.
use customer_identity_domain::{
    administration::AdministratorGrant,
    directory::{DirectoryStatus, IdentityDirectory, SignupPolicy},
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityRef};
use std::future::Future;

/// Sanitized errors safe to map at the transport boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdministrationError {
    /// Invalid settings or transition.
    Invalid,
    /// No current administrator authentication.
    Unauthenticated,
    /// Insufficient current authority.
    Forbidden,
    /// Missing or foreign resource.
    NotFound,
    /// Stale entity or security revision.
    Conflict,
    /// Persistence, crypto or required audit unavailable.
    Unavailable,
}
/// Mutation intent; immutable identity/issuer are never patchable.
#[derive(Debug, Clone)]
pub enum DirectoryMutation {
    /// Change validated display/settings values.
    Update {
        /// New display name.
        name: String,
        /// Current registration gate.
        signup_policy: SignupPolicy,
    },
    /// Change enrollment settings without changing the display name.
    Settings {
        /// Current enrollment policy.
        signup_policy: SignupPolicy,
        /// Optional explicit customer organization-creation policy; absence preserves it.
        allow_organization_creation: Option<bool>,
        /// Optional opt-in; omission preserves current behavior.
        allow_agent_delegation: Option<bool>,
    },
    /// Explicit lifecycle transition.
    Transition(DirectoryStatus),
}
/// Administrator identity and security revision resolved from a valid session.
#[derive(Debug, Clone, Copy)]
pub struct AdministratorContext {
    /// Must be a management-plane identity; stores reject other scopes.
    pub actor: IdentityRef,
    /// Session selector whose validity is rechecked under the mutation lock.
    pub session_id: identity_core_domain::session::SessionId,
    /// Revision rechecked with status/session and authority inside the transaction.
    pub security_revision: u64,
}
/// Atomic capability for directory changes, not a generic CRUD repository.
pub trait DirectoryAdministration: Send + Sync {
    /// Lock/recheck administrator eligibility and owner grant, create directory and
    /// immutable configured issuer, and append audit in one commit.
    fn create(
        &self,
        actor: AdministratorContext,
        name: String,
    ) -> impl Future<Output = Result<IdentityDirectory, AdministrationError>> + Send;
    /// Lock/recheck administrator and directory revision/authority; apply domain
    /// transition and append audit atomically. Foreign references are NotFound.
    fn mutate(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        expected_revision: u64,
        mutation: DirectoryMutation,
    ) -> impl Future<Output = Result<IdentityDirectory, AdministrationError>> + Send;
}
/// Atomic authority-change capability with serialized last-owner protection.
pub trait AdministratorDelegation: Send + Sync {
    /// Recheck current permission subset and revision under the same transaction
    /// lock that protects last-owner suspension/removal; commit grant plus audit.
    fn grant(
        &self,
        actor: AdministratorContext,
        recipient: IdentityRef,
        expected_revision: u64,
        grant: AdministratorGrant,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
/// Focused directory workflow, injectable without runtime/database dependencies.
pub struct ManageDirectory<P> {
    /// Atomic directory persistence capability.
    port: P,
}
/// Construction and command dispatch; final decisions are rechecked atomically.
impl<P: DirectoryAdministration> ManageDirectory<P> {
    /// Selects the atomic adapter at the composition root.
    pub fn new(port: P) -> Self {
        Self { port }
    }
    /// Rejects malformed display names before entering the atomic creation port.
    pub async fn create(
        &self,
        actor: AdministratorContext,
        name: String,
    ) -> Result<IdentityDirectory, AdministrationError> {
        if name.trim().is_empty() || name.chars().count() > 200 {
            return Err(AdministrationError::Invalid);
        }
        self.port.create(actor, name).await
    }
    /// Executes a revision-bound transition through the atomic port.
    pub async fn mutate(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        revision: u64,
        mutation: DirectoryMutation,
    ) -> Result<IdentityDirectory, AdministrationError> {
        if revision == 0 || revision > i64::MAX as u64 {
            return Err(AdministrationError::Invalid);
        }
        self.port.mutate(actor, directory, revision, mutation).await
    }
}

/// Directory reads retain the same current administrator and scope checks as writes.
pub trait DirectoryReader: Send + Sync {
    /// Reads one explicitly authorized directory; foreign/missing IDs are indistinguishable.
    fn read(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
    ) -> impl Future<Output = Result<IdentityDirectory, AdministrationError>> + Send;
    /// Lists only authorized directories using bounded UUID keyset pagination.
    fn list(
        &self,
        actor: AdministratorContext,
        after: Option<IdentityDirectoryId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<IdentityDirectory>, AdministrationError>> + Send;
}
