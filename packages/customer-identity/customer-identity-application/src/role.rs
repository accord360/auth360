//! Role lifecycle and independent direct/group mapping capabilities.
use crate::administration::{AdministrationError, AdministratorContext};
use customer_identity_domain::role::{RoleSettings, RoleSubject};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Current role definition; scopes are identities rather than reusable names.
pub struct Role {
    /// Stable directory-local identity.
    pub id: IdentityId,
    /// Immutable owner.
    pub directory: IdentityDirectoryId,
    /// Mutable definition.
    pub settings: RoleSettings,
    /// Optimistic revision.
    pub revision: u64,
}
/// Direct or group-derived role mapping metadata.
pub struct RoleMapping {
    /// Stable mapping identifier until explicit removal.
    pub id: IdentityId,
    /// Target customer or group.
    pub subject: RoleSubject,
    /// Referenced role identity.
    pub role: IdentityId,
    /// Optimistic revision used for removal.
    pub revision: u64,
}
/// Narrow role lifecycle capability with transactional authority and audit checks.
pub trait RoleAdministration: Send + Sync {
    /// Creates a bounded role definition after validating same-directory scope IDs.
    fn create_role(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        settings: RoleSettings,
    ) -> impl Future<Output = Result<Role, AdministrationError>> + Send;
    /// Reads one live role after roles.read authorization.
    fn read_role(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> impl Future<Output = Result<Role, AdministrationError>> + Send;
    /// Lists a bounded UUID keyset page.
    fn list_roles(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<Role>, AdministrationError>> + Send;
    /// Replaces mutable definition at the expected revision, preserving identity.
    fn update_role(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        settings: RoleSettings,
    ) -> impl Future<Output = Result<Role, AdministrationError>> + Send;
    /// Retires only after explicit removal of all live mappings.
    fn retire_role(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
/// Role mappings do not themselves assign access to any application client.
pub trait RoleMappings: Send + Sync {
    /// Adds a unique subject-role link in one directory.
    fn add_role_mapping(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        subject: RoleSubject,
        role: IdentityId,
    ) -> impl Future<Output = Result<RoleMapping, AdministrationError>> + Send;
    /// Lists only the selected subject's mappings.
    fn role_mappings(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        subject: RoleSubject,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<RoleMapping>, AdministrationError>> + Send;
    /// Removes the exact revision and appends audit atomically.
    fn remove_role_mapping(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        subject: RoleSubject,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
