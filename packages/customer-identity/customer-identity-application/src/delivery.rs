//! Bounded durable delivery orchestration, independent of SMTP and database runtimes.
use customer_identity_domain::challenge::ChallengePurpose;
use identity_core_application::ports::{envelope::EnvelopeContext, opaque_token::TokenPurpose};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use std::future::Future;

/// Sanitized dependency failure; never contains provider output or message content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryUnavailable;

/// One leased encrypted message. Deliberately neither Debug nor Serialize.
pub struct DeliveryJob {
    /// Fully scoped owner/purpose/record context reconstructed by the queue.
    pub context: EnvelopeContext,
    /// Durable message identity.
    pub id: IdentityId,
    /// Allowlisted delivery purpose.
    pub purpose: DeliveryPurpose,
    /// Unpredictable ownership fence for this delivery attempt.
    pub lease: IdentityId,
    /// Authenticated ciphertext; raw recipient and token are absent.
    pub encrypted_payload: Vec<u8>,
}
/// Atomic lease/retry/purge persistence, never a generic CRUD repository.
pub trait DeliveryQueue: Send + Sync {
    /// Purges a bounded batch of expired/invalid payloads even when SMTP is unavailable.
    fn cleanup(&self) -> impl Future<Output = Result<(), DeliveryUnavailable>> + Send;
    /// Claims at most one current job with a bounded lease and bounded cleanup.
    fn claim(
        &self,
    ) -> impl Future<Output = Result<Option<DeliveryJob>, DeliveryUnavailable>> + Send;
    /// Fences acknowledgments by the current unexpired lease. Success purges payload;
    /// failure schedules bounded backoff or expires exhausted work without changing identities.
    fn finish(
        &self,
        job: &DeliveryJob,
        delivered: bool,
    ) -> impl Future<Output = Result<(), DeliveryUnavailable>> + Send;
}
/// Bounded authenticated decryption and delivery. Implementations impose a total deadline.
pub trait DeliverMessage: Send + Sync {
    /// Sends only after authenticating all envelope context; never logs delivery material.
    fn deliver(
        &self,
        job: &DeliveryJob,
    ) -> impl Future<Output = Result<(), DeliveryUnavailable>> + Send;
}
/// Useful bounded progress with no identifiers or payloads.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeliveryProgress {
    /// Accepted by the configured delivery provider.
    pub delivered: u16,
    /// Failed attempts persisted for retry or terminal expiry.
    pub failed: u16,
}
/// Coordinates durable work without owning a scheduler, runtime or transport.
pub struct DeliveryWorker<Q, D> {
    /// Transactional queue adapter.
    queue: Q,
    /// Configured delivery capability, never a silent fallback.
    delivery: D,
}
impl<Q: DeliveryQueue, D: DeliverMessage> DeliveryWorker<Q, D> {
    /// Injects independent persistence and delivery implementations.
    pub fn new(queue: Q, delivery: D) -> Self {
        Self { queue, delivery }
    }
    /// Runs bounded retention work independently of provider availability.
    pub async fn maintain(&self) -> Result<(), DeliveryUnavailable> {
        self.queue.cleanup().await
    }
    /// Processes at most sixteen jobs, claiming each immediately before delivery so
    /// earlier sends cannot consume another queued job's lease period.
    pub async fn run_batch(&self) -> Result<DeliveryProgress, DeliveryUnavailable> {
        let mut result = DeliveryProgress::default();
        for _ in 0..16 {
            let Some(job) = self.queue.claim().await? else {
                break;
            };
            let delivered = self.delivery.deliver(&job).await.is_ok();
            self.queue.finish(&job, delivered).await?;
            if delivered {
                result.delivered += 1
            } else {
                result.failed += 1
            }
        }
        Ok(result)
    }
}

/// Decrypted transient delivery input; never log or serialize through HTTP.
pub struct MailMessage {
    /// Stable identity for provider deduplication hints.
    pub id: IdentityId,
    /// Identity plane and optional directory for the hosted UI route.
    pub scope: IdentityScope,
    /// Stored recipient, not a completion-request parameter.
    pub recipient: String,
    /// Allowlisted template purpose.
    pub purpose: DeliveryPurpose,
    /// One-use selector and bearer, explicitly redacted in diagnostics.
    pub token: identity_core_application::session::token::SessionToken,
}
/// Narrow outbound mail capability; SMTP and explicit local capture are replaceable.
pub trait MailTransport: Send + Sync {
    /// Delivers bounded content or returns only a sanitized dependency failure.
    fn send(
        &self,
        message: MailMessage,
    ) -> impl Future<Output = Result<(), DeliveryUnavailable>> + Send;
}

/// Explicit delivery templates span customer and administrator planes without sharing proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryPurpose {
    /// Existing customer account challenge.
    Customer(ChallengePurpose),
    /// Directory-local organization membership invitation.
    OrganizationInvitation,
    /// Product administrator onboarding invitation.
    AdministratorInvitation,
    /// Product administrator credential recovery.
    AdministratorRecovery,
    /// Informational passkey security change, without a sign-in/recovery link proof.
    PasskeySecurityNotice,
}
impl DeliveryPurpose {
    /// Stable template vocabulary.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Customer(purpose) => purpose.as_str(),
            Self::OrganizationInvitation => "organization_invitation",
            Self::AdministratorInvitation => "administrator_invitation",
            Self::AdministratorRecovery => "administrator_recovery",
            Self::PasskeySecurityNotice => "passkey_security_notice",
        }
    }
    /// Cryptographic purpose expected for this template.
    pub fn token_purpose(self) -> TokenPurpose {
        match self {
            Self::Customer(ChallengePurpose::Activation) => TokenPurpose::Activation,
            Self::Customer(ChallengePurpose::Verification) => TokenPurpose::Verification,
            Self::Customer(ChallengePurpose::Recovery) => TokenPurpose::Recovery,
            Self::Customer(ChallengePurpose::Invitation) => TokenPurpose::Invitation,
            Self::Customer(ChallengePurpose::PasskeySignup) => TokenPurpose::PasskeySignup,
            Self::Customer(ChallengePurpose::PasskeyRecovery) => TokenPurpose::PasskeyRecovery,
            Self::OrganizationInvitation => TokenPurpose::OrganizationInvitation,
            Self::AdministratorInvitation => TokenPurpose::AdministratorInvitation,
            Self::AdministratorRecovery => TokenPurpose::AdministratorRecovery,
            Self::PasskeySecurityNotice => TokenPurpose::PasskeySecurityNotice,
        }
    }
    /// Prevents a delivery template from crossing identity planes.
    pub fn accepts_scope(self, scope: IdentityScope) -> bool {
        match self {
            Self::AdministratorInvitation | Self::AdministratorRecovery => {
                matches!(scope, IdentityScope::Management)
            }
            _ => matches!(scope, IdentityScope::Application { .. }),
        }
    }
}
