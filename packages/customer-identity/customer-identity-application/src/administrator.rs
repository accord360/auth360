//! Deployment-local administrator lifecycle and bounded authority delegation.
use crate::administration::{AdministrationError, AdministratorContext};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Safe administrator metadata, never credentials or sessions.
pub struct Administrator {
    /// Management-plane identity.
    pub id: IdentityId,
    /// Normalized login identifier.
    pub identifier: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Pending, active or suspended.
    pub status: String,
    /// Optimistic entity revision.
    pub revision: u64,
}
/// One exact directory grant or explicit deployment ownership.
pub struct Grant {
    /// Stable grant identity.
    pub id: IdentityId,
    /// None only for deployment ownership.
    pub directory: Option<IdentityDirectoryId>,
    /// Explicit deployment-owner authority.
    pub deployment_owner: bool,
    /// Closed permission vocabulary, empty for ownership.
    pub permissions: Vec<String>,
    /// Optimistic grant revision.
    pub revision: u64,
}
/// Revision-bound delegation intent; zero revision creates a previously absent grant.
pub struct SetGrant {
    /// Recipient in the management plane.
    pub administrator: IdentityId,
    /// Stable grant selector.
    pub id: IdentityId,
    /// Zero for creation, otherwise exact stored revision.
    pub expected_revision: u64,
    /// Exact directory, absent for deployment ownership.
    pub directory: Option<IdentityDirectoryId>,
    /// Explicit deployment owner flag.
    pub deployment_owner: bool,
    /// Explicit permission subset.
    pub permissions: Vec<String>,
}
/// Atomic administration operations recheck identity, authority and final-owner safety.
pub trait Administrators: Send + Sync {
    /// Lists deployment-local administrators for current owners only.
    fn administrators(
        &self,
        actor: AdministratorContext,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<Administrator>, AdministrationError>> + Send;
    /// Reads one administrator for current owners only.
    fn administrator(
        &self,
        actor: AdministratorContext,
        id: IdentityId,
    ) -> impl Future<Output = Result<Administrator, AdministrationError>> + Send;
    /// Changes eligibility while retaining at least one usable owner.
    fn administrator_status(
        &self,
        actor: AdministratorContext,
        id: IdentityId,
        revision: u64,
        active: bool,
    ) -> impl Future<Output = Result<Administrator, AdministrationError>> + Send;
    /// Lists only grants the caller can currently delegate.
    fn administrator_grants(
        &self,
        actor: AdministratorContext,
        id: IdentityId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<Grant>, AdministrationError>> + Send;
    /// Creates or replaces an exact grant without escalating caller authority.
    fn set_administrator_grant(
        &self,
        actor: AdministratorContext,
        input: SetGrant,
    ) -> impl Future<Output = Result<Grant, AdministrationError>> + Send;
    /// Removes an exact grant, preserving the final eligible owner.
    fn remove_administrator_grant(
        &self,
        actor: AdministratorContext,
        administrator: IdentityId,
        grant: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}

/// Delivered administrator invitation receipt, without a raw bearer proof.
pub struct AdministratorInvitation {
    /// Pending administrator identity.
    pub administrator: IdentityId,
    /// One-use challenge identity.
    pub id: IdentityId,
    /// Exclusive expiration.
    pub expires_at_seconds: i64,
}
/// Management challenges cannot be substituted with any customer-plane token.
pub trait AdministratorChallenges: Send + Sync {
    /// Owner-only invitation; credentials are chosen by the recipient.
    fn invite_administrator(
        &self,
        actor: AdministratorContext,
        identifier: String,
        display_name: String,
    ) -> impl Future<Output = Result<AdministratorInvitation, AdministrationError>> + Send;
    /// Non-disclosing recovery start for eligible administrators.
    fn recover_administrator(
        &self,
        identifier: String,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
    /// Consumes a route-selected purpose and replaces credentials/sessions atomically.
    fn complete_administrator_challenge(
        &self,
        token: &identity_core_application::session::token::SessionToken,
        invitation: bool,
        password: identity_core_application::authentication::input::PasswordHash,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}

/// Explicit offline recovery; composition must never mount this capability on HTTP.
pub trait OperatorRecovery: Send + Sync {
    /// Restores one existing administrator as an owner, invalidates sessions/proofs and audits atomically.
    fn recover_owner(
        &self,
        identifier: String,
        password: identity_core_application::authentication::input::PasswordHash,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
