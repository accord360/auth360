//! Shared refresh coordination. Product stores own scoped custody and atomic fencing.
use crate::ports::error::DependencyError;
use identity_core_domain::{
    connection::RefreshOutcome,
    delegation::{ConnectionId, DelegationContext},
};
use std::future::Future;

/// A scoped connection lookup from trusted host context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultContext {
    /// Trusted namespace and owner, resolved by product composition/authentication.
    pub owner: DelegationContext,
    /// Owned connection identifier.
    pub connection: ConnectionId,
    /// Expected consent generation, never inferred from ciphertext.
    pub generation: u64,
}

/// Customer/application authorization context for backend-deliverable access custody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderVaultContext {
    /// Authenticated connection namespace and generation.
    pub connection: VaultContext,
    /// Immutable registered confidential application.
    pub client: identity_core_domain::identity::IdentityId,
    /// Explicit customer authorization; never an old action grant.
    pub authorization: identity_core_domain::identity::IdentityId,
}

/// Store-issued persistent refresh fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshFence {
    /// Scoped credential generation.
    pub context: VaultContext,
    /// Unique persistent operation number.
    pub operation: u64,
}

/// Refresh result contains only lifecycle outcome; tokens remain inside provider/store adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshStatus {
    /// Current product or connector policy disables use.
    Disabled,
    /// Provider explicitly declined renewal without consuming credentials; retry later.
    RetryLater,
    /// Provider explicitly rejected this exchange due to quota.
    RateLimited,
    /// Credentials remain current and ready.
    Ready,
    /// Another worker owns refresh; wait boundedly, never steal an uncertain exchange.
    Busy,
    /// Customer must reconnect or operator must reconcile an uncertain exchange.
    ReconnectRequired,
    /// Local connection use has been disabled permanently for this generation.
    Disconnected,
}

/// Redacted bounded provider credential; deliberately not serializable.
pub struct ProviderSecret(String);
impl ProviderSecret {
    /// Validates bounded nonempty credential material without interpreting it.
    pub fn new(value: String) -> Result<Self, DependencyError> {
        if value.is_empty() || value.len() > 8192 || value.chars().any(char::is_control) {
            return Err(DependencyError::InvalidData);
        }
        Ok(Self(value))
    }
    /// Exposes exact bytes only for trusted provider transport or encrypted persistence.
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for ProviderSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProviderSecret([REDACTED])")
    }
}
/// Credentials resolved by the scoped store after a persistent claim.
#[derive(Debug)]
pub struct RefreshRequest {
    /// Registered upstream client ID, never request-provided.
    pub client_id: String,
    /// Independent connector client credential.
    pub client_secret: ProviderSecret,
    /// Current encrypted-at-rest provider refresh credential.
    pub refresh_token: ProviderSecret,
}
/// Validated exchange output held only in trusted server memory.
#[derive(Debug)]
pub struct RefreshedCredentials {
    /// Exact scopes returned on refresh; absence retains the previously verified grant.
    pub scopes: Option<Vec<String>>,
    /// New access credential.
    pub access_token: ProviderSecret,
    /// Optional rotation; absence preserves prior refresh material.
    pub refresh_token: Option<ProviderSecret>,
    /// Bounded lifetime in seconds, checked again by persistence.
    pub expires_in: u32,
}
/// Provider exchange outcome with recoverable data only on success.
#[derive(Debug)]
pub enum RefreshResult {
    /// Validated new credentials awaiting durable commit.
    Credentials(RefreshedCredentials),
    /// Sanitized failure classification; Succeeded is not a valid failure.
    Failure(RefreshOutcome),
}
impl RefreshResult {
    /// Maps transport output to the pure lifecycle transition.
    pub fn outcome(&self) -> RefreshOutcome {
        match self {
            Self::Credentials(_) => RefreshOutcome::Succeeded,
            Self::Failure(RefreshOutcome::Succeeded) => RefreshOutcome::Uncertain,
            Self::Failure(outcome) => *outcome,
        }
    }
}
/// Claim result distinguishes busy workers from terminal blocked states.
#[derive(Debug)]
pub enum RefreshClaim {
    /// This worker owns the sole exchange and receives redacted input.
    Claimed(RefreshFence, RefreshRequest),
    /// No exchange is necessary or permitted.
    Status(RefreshStatus),
}
/// Atomic persistence contract for scoped credential lifecycle.
pub trait VaultStore: Send + Sync {
    /// Claims a ready expired generation exactly once and records intent. Existing refreshing
    /// or uncertain generations cannot be claimed merely because a lease timed out.
    fn claim_refresh(
        &self,
        context: VaultContext,
    ) -> impl Future<Output = Result<RefreshClaim, DependencyError>> + Send;
    /// Encrypts and commits the fenced outcome and replacement atomically, rechecking
    /// owner, current connection state/generation and audit. Rejects late success after disconnect.
    fn finish_refresh(
        &self,
        fence: RefreshFence,
        outcome: RefreshResult,
    ) -> impl Future<Output = Result<RefreshStatus, DependencyError>> + Send;
    /// Disables local use and grants before scheduling separately encrypted bounded revocation.
    fn disconnect(
        &self,
        context: VaultContext,
    ) -> impl Future<Output = Result<(), DependencyError>> + Send;
}

/// Stateless provider transport; it cannot access storage, custody or consent.
pub trait OAuthConnectionProvider: Send + Sync {
    /// Exchanges once. Network uncertainty must return Uncertain, never transient rejection.
    fn refresh(&self, request: RefreshRequest) -> impl Future<Output = RefreshResult> + Send;
}

/// Coordinates one exchange outside storage transactions. A crash leaves the persistent
/// fence unresolved; recovery must mark uncertain or request reconnect rather than replay.
pub async fn refresh_connection<S: VaultStore, P: OAuthConnectionProvider>(
    store: &S,
    provider: &P,
    context: VaultContext,
) -> Result<RefreshStatus, DependencyError> {
    match store.claim_refresh(context).await? {
        RefreshClaim::Status(status) => Ok(status),
        RefreshClaim::Claimed(fence, request) => {
            let outcome = provider.refresh(request).await;
            store.finish_refresh(fence, outcome).await
        }
    }
}

/// Server-owned initial exchange inputs; never serialize into browser or model state.
pub struct ConnectExchange {
    /// Configured Google client ID.
    pub client_id: String,
    /// Write-only configured client credential.
    pub client_secret: ProviderSecret,
    /// One-use provider code.
    pub code: ProviderSecret,
    /// Original exact callback URI selected by trusted composition.
    pub callback: String,
    /// Original transaction PKCE verifier.
    pub verifier: ProviderSecret,
    /// Original transaction ID-token nonce.
    pub nonce: String,
}
/// Validated provider identity and durable credentials, for custody storage only.
pub struct ConnectedCredentials {
    /// Provider-returned email for display only; never an account identity key.
    pub account_email: Option<String>,
    /// Cryptographically verified Google subject.
    pub subject: String,
    /// Verified granted scope ceiling.
    pub scopes: Vec<String>,
    /// Initial access and mandatory refresh credential.
    pub credentials: RefreshedCredentials,
}

/// Initial connection and revocation transport, independent of customer storage.
pub trait ConnectionProvider: Send + Sync {
    /// Compares verified permissions for reconnect. Providers may recognize only
    /// documented equivalent spellings; custody retains the actual returned set.
    fn reconnect_scopes_match(&self, requested: &[String], actual: &[String]) -> bool {
        requested == actual
    }
    /// Exchanges once, validating provider identity, nonce, granted scopes and durable access.
    fn connect(
        &self,
        request: ConnectExchange,
    ) -> impl Future<Output = Result<ConnectedCredentials, DependencyError>> + Send;
    /// Requests upstream invalidation without returning provider bodies or credentials.
    fn revoke(
        &self,
        token: &ProviderSecret,
    ) -> impl Future<Output = Result<(), DependencyError>> + Send;
}
