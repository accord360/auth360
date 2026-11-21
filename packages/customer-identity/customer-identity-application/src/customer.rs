//! Scoped customer administration through a focused atomic persistence boundary.
use crate::administration::{AdministrationError, AdministratorContext};
use customer_identity_domain::customer::CustomerStatus;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;

/// Safe administrative projection with no credential or session material.
pub struct Customer {
    /// Directory-local subject.
    pub id: IdentityId,
    /// Owning directory.
    pub directory: IdentityDirectoryId,
    /// Editable display profile.
    pub display_name: String,
    /// Canonical login lookup value.
    pub identifier: String,
    /// Ownership proof is changed only by challenge consumption.
    pub verified: bool,
    /// Current lifecycle state.
    pub status: CustomerStatus,
    /// Optimistic concurrency revision.
    pub revision: u64,
}

/// Explicit actions cannot alter identity ownership or verification.
pub enum CustomerMutation {
    /// Update only the display profile.
    Rename(String),
    /// Deny authentication and invalidate existing sessions.
    Suspend,
    /// Restore eligibility without bypassing verification.
    Reactivate,
    /// Invalidate all current sessions while retaining account eligibility.
    RevokeSessions,
}

/// Atomic authorization, lifecycle persistence and audit capability.
pub trait CustomerAdministration: Send + Sync {
    /// Create an unverified pending identity, never an administrator-selected password.
    fn create(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        identifier: String,
        display_name: String,
    ) -> impl Future<Output = Result<Customer, AdministrationError>> + Send;
    /// Return one current identity only after checking exact-directory read authority.
    fn read(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> impl Future<Output = Result<Customer, AdministrationError>> + Send;
    /// Return a bounded UUID-ordered page, scoped before pagination.
    fn list(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<Customer>, AdministrationError>> + Send;
    /// Recheck current authority/revision and commit the action with its audit event.
    fn mutate(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        mutation: CustomerMutation,
    ) -> impl Future<Output = Result<Customer, AdministrationError>> + Send;
}
