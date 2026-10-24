//! Client assignment administration and effective-authority preview capabilities.
use crate::administration::{AdministrationError, AdministratorContext};
use customer_identity_domain::{authority::EffectiveAuthority, role::RoleSubject};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Assignment permits client access but never creates a scope entitlement.
pub struct ClientAssignment {
    /// Stable assignment identity until removal.
    pub id: IdentityId,
    /// Owning client.
    pub client: IdentityId,
    /// Typed directory-local user or group target.
    pub subject: RoleSubject,
    /// Optimistic removal revision.
    pub revision: u64,
}
/// Independent client access administration; it never edits role definitions or mappings.
pub trait ClientAssignments: Send + Sync {
    /// Adds a unique same-directory subject assignment after current clients.write authorization.
    fn add_assignment(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        client: IdentityId,
        subject: RoleSubject,
    ) -> impl Future<Output = Result<ClientAssignment, AdministrationError>> + Send;
    /// Lists one target kind using a bounded UUID cursor.
    fn assignments(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        client: IdentityId,
        groups: bool,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<ClientAssignment>, AdministrationError>> + Send;
    /// Removes one exact-context revision and commits audit atomically.
    fn remove_assignment(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        client: IdentityId,
        groups: bool,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
/// Administrative preview must delegate to the same transaction-local resolver as issuance.
pub trait AuthorityPreview: Send + Sync {
    /// Resolves one current customer/client context after roles.read authorization.
    fn preview_authority(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        user: IdentityId,
        client: IdentityId,
    ) -> impl Future<Output = Result<EffectiveAuthority, AdministrationError>> + Send;
}
