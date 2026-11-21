//! Product-neutral delegation snapshots. Values are not authentication evidence.
use crate::identity::IdentityRef;
use jiff::Timestamp;
use uuid::Uuid;

macro_rules! identifier {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(Uuid);
        impl $name {
            /// Wraps a non-secret identifier without establishing authority.
            pub fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }
            /// Returns the persistence identifier.
            pub fn as_uuid(&self) -> &Uuid {
                &self.0
            }
        }
    };
}
identifier!(
    AgentId,
    "Registered software actor, distinct from a human identity."
);
identifier!(
    ConnectionId,
    "Owned upstream connection; possession grants no access."
);
identifier!(DelegationId, "Consent record; possession grants no access.");

/// Trusted composition namespace; never infer this from request claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DelegationContext {
    /// Stable product identifier chosen by the host.
    pub product: Uuid,
    /// Immutable deployment identifier chosen by the host.
    pub deployment: Uuid,
    /// Scoped customer or workforce identity.
    pub owner: IdentityRef,
}

/// Immutable consent bindings checked against current host state on every use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentBinding {
    /// Product, deployment and scoped owner.
    pub context: DelegationContext,
    /// Authenticated software actor.
    pub agent: AgentId,
    /// Selected owned connection.
    pub connection: ConnectionId,
    /// Connection consent generation.
    pub connection_generation: u64,
    /// Owner security revision at approval.
    pub security_revision: u64,
    /// Registered local scope/action mapping revision.
    pub mapping_revision: u64,
    /// Exact executor audience.
    pub audience: String,
    /// Registered local scopes approved by the customer.
    pub scopes: Vec<String>,
}

/// Sanitized denial reasons shared by product hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationDenial {
    /// Context or current revision differs from consent.
    BindingChanged,
    /// Requested authority is outside the approved ceiling.
    ScopeDenied,
    /// Lifetime is invalid, not started, or expired.
    InvalidLifetime,
    /// The grant was revoked.
    Revoked,
    /// The admitted-call limit is exhausted.
    BudgetExhausted,
}

/// Persisted snapshot. Atomic stores must recheck current state before admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// Non-secret record identifier.
    pub id: DelegationId,
    /// Immutable approved authority.
    pub binding: ConsentBinding,
    /// Inclusive lifetime start.
    pub created_at: Timestamp,
    /// Exclusive lifetime end.
    pub expires_at: Timestamp,
    /// Maximum number of admitted calls.
    pub call_limit: u32,
    /// Calls already admitted, including failed dispatches.
    pub admitted_calls: u32,
    /// Explicit revocation state.
    pub revoked: bool,
}

impl Delegation {
    /// Checks common rules; hosts additionally check current policy and token/session state.
    pub fn check(
        &self,
        current: &ConsentBinding,
        scopes: &[String],
        now: Timestamp,
    ) -> Result<(), DelegationDenial> {
        if self.revoked {
            return Err(DelegationDenial::Revoked);
        }
        if self.created_at >= self.expires_at || now < self.created_at || now >= self.expires_at {
            return Err(DelegationDenial::InvalidLifetime);
        }
        if &self.binding != current {
            return Err(DelegationDenial::BindingChanged);
        }
        if scopes.is_empty() || scopes.iter().any(|s| !self.binding.scopes.contains(s)) {
            return Err(DelegationDenial::ScopeDenied);
        }
        if self.admitted_calls >= self.call_limit {
            return Err(DelegationDenial::BudgetExhausted);
        }
        Ok(())
    }
}
