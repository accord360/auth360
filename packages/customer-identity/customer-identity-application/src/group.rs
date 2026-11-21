//! Atomic group and membership ports with exact-directory authorization.
use crate::administration::{AdministrationError, AdministratorContext};
use customer_identity_domain::group::GroupStatus;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;

/// Safe group projection without effective roles or client-access claims.
pub struct Group {
    /// Directory-local group identity.
    pub id: IdentityId,
    /// Immutable owning directory.
    pub directory: IdentityDirectoryId,
    /// Human-readable display name.
    pub name: String,
    /// Current lifecycle.
    pub status: GroupStatus,
    /// Optimistic revision.
    pub revision: u64,
}
/// Membership state is distinct from current eligibility of its group and user.
pub struct GroupMembership {
    /// Stable membership identity.
    pub id: IdentityId,
    /// Owning group.
    pub group: IdentityId,
    /// Directory-local customer.
    pub user: IdentityId,
    /// Whether this membership has not been removed.
    pub active: bool,
    /// Whether membership currently participates in group membership resolution.
    pub eligible: bool,
    /// Optimistic revision.
    pub revision: u64,
}
/// Focused group lifecycle capability, including audit in every mutation.
pub trait GroupAdministration: Send + Sync {
    /// Creates an active named group under current groups.write authority.
    fn create_group(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        name: String,
    ) -> impl Future<Output = Result<Group, AdministrationError>> + Send;
    /// Reads an authorized nonretired group.
    fn read_group(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> impl Future<Output = Result<Group, AdministrationError>> + Send;
    /// Lists a bounded directory-local UUID page.
    fn list_groups(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<Group>, AdministrationError>> + Send;
    /// Updates name/lifecycle at the current revision; retirement is terminal.
    fn update_group(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        name: String,
        status: GroupStatus,
    ) -> impl Future<Output = Result<Group, AdministrationError>> + Send;
    /// Logically deletes the group, retaining inactive membership and audit history.
    fn retire_group(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
/// Independent membership capability shared by administration and future authority resolution.
pub trait GroupMembers: Send + Sync {
    /// Lists current membership records with current eligibility, without granting client access.
    fn members(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        group: IdentityId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<GroupMembership>, AdministrationError>> + Send;
    /// Adds one eligible same-directory user to an active group, rejecting duplicates.
    fn add_member(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        group: IdentityId,
        user: IdentityId,
        revision: Option<u64>,
    ) -> impl Future<Output = Result<GroupMembership, AdministrationError>> + Send;
    /// Revision-bound removal deactivates membership without losing ownership history.
    fn remove_member(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        group: IdentityId,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
