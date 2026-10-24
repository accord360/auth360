//! Explicit customer enrollment intents and atomic persistence capabilities.
use crate::{
    administration::{AdministrationError, AdministratorContext},
    challenge::ChallengeReceipt,
};
use identity_core_application::authentication::input::PasswordHash;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;

/// Public signup reserves a pending identity and stores only an enrolled password hash.
pub struct SignupCustomer {
    /// Trusted route scope.
    pub directory: IdentityDirectoryId,
    /// Normalized by the domain before persistence.
    pub identifier: String,
    /// Display profile, never an authorization claim.
    pub display_name: String,
    /// Hash created by the bounded enrollment adapter before entering the transaction.
    pub password: PasswordHash,
}
/// Authenticated invitation receipt; no link token is returned to the administrator.
pub struct CustomerInvitation {
    /// Pending directory-local recipient.
    pub user: IdentityId,
    /// Safe delivery metadata.
    pub challenge: ChallengeReceipt,
}
/// Narrow enrollment capability, committing account/challenge/outbox/audit together.
pub trait CustomerEnrollment: Send + Sync {
    /// Applies the current signup policy; forbidden or duplicate requests are successful no-ops.
    fn signup(
        &self,
        input: SignupCustomer,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
    /// Creates or invites an existing pending recipient without overwriting another account.
    fn invite(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        identifier: String,
        display_name: String,
    ) -> impl Future<Output = Result<CustomerInvitation, AdministrationError>> + Send;
    /// Starts recovery or resends pending activation with the same unknown-account response.
    fn resend(
        &self,
        directory: IdentityDirectoryId,
        identifier: String,
        recovery: bool,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}

/// Applies customer password policy and uses the injected bounded hashing capability.
pub async fn enroll_password<
    H: identity_core_application::ports::authentication::PasswordEnrollment,
>(
    hashes: &H,
    value: String,
) -> Result<PasswordHash, AdministrationError> {
    if value.chars().count() < 12 {
        return Err(AdministrationError::Invalid);
    }
    let password = identity_core_application::authentication::input::Password::new(value)
        .map_err(|_| AdministrationError::Invalid)?;
    hashes
        .hash(&password)
        .await
        .map_err(|_| AdministrationError::Unavailable)
}
