//! Scoped organization capabilities shared by administration and customer self-service.
use crate::administration::{AdministrationError, AdministratorContext};
use customer_identity_domain::organization::OrganizationRole;
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Authority is rechecked in the mutation transaction, never trusted from an organization ID.
pub enum OrganizationActor<'a> {
    /// Product administrator with exact-directory permission.
    Administrator(AdministratorContext),
    /// Customer session; membership and directory policy determine authority.
    Customer(&'a SessionToken),
}
/// Safe organization projection.
pub struct Organization {
    /// Stable directory-local organization identity.
    pub id: IdentityId,
    /// Display name.
    pub name: String,
    /// Current lifecycle state.
    pub enabled: bool,
    /// Optimistic revision.
    pub revision: u64,
}
/// Current or retained inactive membership projection.
pub struct OrganizationMember {
    /// Directory-local customer.
    pub user: IdentityId,
    /// Explicit membership role.
    pub role: OrganizationRole,
    /// Whether the membership grants current access.
    pub active: bool,
    /// Optimistic membership revision.
    pub revision: u64,
}
/// Explicit organization mutation; no owner identity can be patched indirectly.
pub enum OrganizationMutation {
    /// Change display metadata.
    Rename(String),
    /// Disable or enable online organization authority.
    SetEnabled(bool),
}
/// Organization lifecycle and membership operations with atomic audit.
pub trait Organizations: Send + Sync {
    /// Creates an organization with exactly one eligible owner; self-service ownership is the actor.
    fn create_organization(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        name: String,
        owner: Option<IdentityId>,
    ) -> impl Future<Output = Result<Organization, AdministrationError>> + Send;
    /// Returns only organizations visible to the current actor.
    fn organizations(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<Organization>, AdministrationError>> + Send;
    /// Reads one visible organization.
    fn organization(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> impl Future<Output = Result<Organization, AdministrationError>> + Send;
    /// Applies a revision-bound metadata/lifecycle change.
    fn mutate_organization(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        mutation: OrganizationMutation,
    ) -> impl Future<Output = Result<Organization, AdministrationError>> + Send;
    /// Reads a bounded membership page within the visible organization.
    fn organization_members(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        id: IdentityId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<OrganizationMember>, AdministrationError>> + Send;
    /// Changes a nonowner role or deactivates a membership; never removes the final owner.
    fn change_organization_member(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        id: IdentityId,
        user: IdentityId,
        revision: u64,
        role: Option<OrganizationRole>,
    ) -> impl Future<Output = Result<OrganizationMember, AdministrationError>> + Send;
    /// Atomically promotes an existing active member and demotes the previous owner.
    fn transfer_organization(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        new_owner: IdentityId,
    ) -> impl Future<Output = Result<Organization, AdministrationError>> + Send;
}

/// Non-secret invitation receipt; delivery owns the one-use link.
pub struct OrganizationInvitation {
    /// Directory-local invitation identity.
    pub id: IdentityId,
    /// Exclusive challenge expiry.
    pub expires_at_seconds: i64,
    /// Optimistic revision for resend.
    pub revision: u64,
}
/// Recipient-bound invitations, separate from account enrollment and administrator proofs.
pub trait OrganizationInvitations: Send + Sync {
    /// Invites an email recipient without creating a synthetic customer password.
    fn invite_organization_member(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        organization: IdentityId,
        recipient: String,
        role: OrganizationRole,
    ) -> impl Future<Output = Result<OrganizationInvitation, AdministrationError>> + Send;
    /// Replaces the proof and purges/replaces the old encrypted payload atomically.
    fn resend_organization_invitation(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        organization: IdentityId,
        invitation: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<OrganizationInvitation, AdministrationError>> + Send;
    /// Requires a current verified recipient session and consumes exactly once.
    fn accept_organization_invitation(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        token: &SessionToken,
    ) -> impl Future<Output = Result<OrganizationMember, AdministrationError>> + Send;
}
