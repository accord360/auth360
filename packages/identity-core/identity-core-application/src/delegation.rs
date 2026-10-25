//! Shared delegation orchestration with host-owned policy and atomic persistence.
use crate::ports::{clock::Clock, error::DependencyError};
use identity_core_domain::delegation::{
    ConsentBinding, Delegation, DelegationDenial, DelegationId,
};
use jiff::Timestamp;
use std::future::Future;

/// Sanitized failures; provider or database details never cross this boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationError {
    /// Current host authority does not permit this operation.
    Denied,
    /// An operation key was already bound to different normalized arguments.
    Conflict,
    /// Common lifetime, binding or scope rules denied admission.
    Rule(DelegationDenial),
    /// A required dependency failed.
    Dependency(DependencyError),
}
impl From<DependencyError> for DelegationError {
    fn from(value: DependencyError) -> Self {
        Self::Dependency(value)
    }
}

/// Trusted host adapter for current identity, token, session and application eligibility.
pub trait DelegationPolicy: Send + Sync {
    /// Resolves current bindings from authenticated server context, never model/body selectors.
    fn current_binding(
        &self,
        id: DelegationId,
    ) -> impl Future<Output = Result<ConsentBinding, DelegationError>> + Send;
}

/// Atomic host store. Implementations must serialize admission with revocation.
pub trait DelegationStore: Send + Sync {
    /// Loads only a record in the authenticated context of this store instance.
    fn load(
        &self,
        id: DelegationId,
    ) -> impl Future<Output = Result<Delegation, DelegationError>> + Send;
    /// Rechecks all current policy, token/session and consent revisions, reserves one call
    /// and persists audit intent in one transaction. The snapshot is not authority.
    /// Idempotency must bind the operation key to actor/grant/action/normalized arguments.
    fn admit(
        &self,
        expected: &Delegation,
        current: &ConsentBinding,
        scopes: &[String],
        operation: &str,
        arguments_digest: &[u8; 32],
        now: Timestamp,
    ) -> impl Future<Output = Result<Admission, DelegationError>> + Send;
    /// Commits customer-confirmed consent, code binding and audit atomically after current
    /// authority and browser interaction validation. Never call with unsigned client input.
    fn finalize_consent(
        &self,
        grant: &Delegation,
    ) -> impl Future<Output = Result<(), DelegationError>> + Send;
    /// Revokes the owned grant and linked local token authority with audit atomically.
    fn revoke(&self, id: DelegationId) -> impl Future<Output = Result<(), DelegationError>> + Send;
}

/// Narrow consent persistence capability for hosts with a separate consent transaction.
pub trait ConsentFinalizer: Send + Sync {
    /// Rechecks current authority and persists consent atomically with its code and audit.
    fn commit_consent(
        &self,
        grant: &Delegation,
    ) -> impl Future<Output = Result<(), DelegationError>> + Send;
}
impl<T: DelegationStore> ConsentFinalizer for T {
    async fn commit_consent(&self, grant: &Delegation) -> Result<(), DelegationError> {
        self.finalize_consent(grant).await
    }
}

/// Narrow execution persistence port, separate from creating and revoking consent.
pub trait ExecutionAdmission: Send + Sync {
    /// Loads a scoped persisted consent snapshot.
    fn load(
        &self,
        id: DelegationId,
    ) -> impl Future<Output = Result<Delegation, DelegationError>> + Send;
    /// Rechecks current authority, idempotency and budget with durable intent atomically.
    fn admit(
        &self,
        expected: &Delegation,
        current: &ConsentBinding,
        scopes: &[String],
        operation: &str,
        arguments_digest: &[u8; 32],
        now: Timestamp,
    ) -> impl Future<Output = Result<Admission, DelegationError>> + Send;
}
impl<T: DelegationStore> ExecutionAdmission for T {
    async fn load(&self, id: DelegationId) -> Result<Delegation, DelegationError> {
        DelegationStore::load(self, id).await
    }
    async fn admit(
        &self,
        expected: &Delegation,
        current: &ConsentBinding,
        scopes: &[String],
        operation: &str,
        arguments_digest: &[u8; 32],
        now: Timestamp,
    ) -> Result<Admission, DelegationError> {
        DelegationStore::admit(
            self,
            expected,
            current,
            scopes,
            operation,
            arguments_digest,
            now,
        )
        .await
    }
}

/// Result of durable admission; duplicates must not dispatch again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// This call owns the durable execution intent.
    Dispatch,
    /// The operation already exists; return status without redispatching.
    AlreadyRecorded,
}

/// Finalizes a freshly approved grant through shared checks and the host's atomic
/// browser-consent transaction. The host must revalidate the authenticated approver,
/// one-use interaction and policy inside `finalize_consent`; this check is not authority.
pub async fn finalize_consent<P: DelegationPolicy, S: ConsentFinalizer, C: Clock>(
    policy: &P,
    store: &S,
    clock: &C,
    grant: &Delegation,
) -> Result<(), DelegationError> {
    if grant.admitted_calls != 0 || grant.revoked {
        return Err(DelegationError::Denied);
    }
    let current = policy.current_binding(grant.id).await?;
    grant
        .check(&current, &grant.binding.scopes, clock.now())
        .map_err(DelegationError::Rule)?;
    store.commit_consent(grant).await
}

/// Checks shared rules before requesting final atomic host admission.
/// Stores still recheck all gates to close policy/refresh/revocation races.
pub async fn authorize_use<P: DelegationPolicy, S: ExecutionAdmission, C: Clock>(
    policy: &P,
    store: &S,
    clock: &C,
    id: DelegationId,
    scopes: &[String],
    operation: &str,
    arguments_digest: &[u8; 32],
) -> Result<Admission, DelegationError> {
    if operation.is_empty() || operation.len() > 128 {
        return Err(DelegationError::Denied);
    }
    let current = policy.current_binding(id).await?;
    let grant = store.load(id).await?;
    grant
        .check(&current, scopes, clock.now())
        .map_err(DelegationError::Rule)?;
    store
        .admit(
            &grant,
            &current,
            scopes,
            operation,
            arguments_digest,
            clock.now(),
        )
        .await
}
