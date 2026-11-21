//! Internal runtime authentication, separate from public OAuth introspection.
use crate::protocol::ProtocolError;
use identity_core_domain::{
    delegation::{AgentId, ConnectionId, DelegationId},
    identity::{IdentityDirectoryId, IdentityId},
};
use std::future::Future;

/// Untrusted invocation evidence. Selectors never establish customer authority.
pub struct RuntimeAuthentication<'a> {
    /// Trusted route directory.
    pub directory: IdentityDirectoryId,
    /// Presented local access token, never a provider credential.
    pub access_token: &'a str,
    /// Exact executor audience chosen by the server composition.
    pub audience: &'a str,
    /// Exact invocation URL chosen by the server, for proof verification.
    pub endpoint: &'a str,
    /// Whether the transport used the DPoP authorization scheme.
    pub proof_scheme: bool,
    /// Optional per-request proof.
    pub dpop: Option<&'a str>,
}

/// Current authenticated delegation snapshot. Execution must recheck it atomically
/// with reservation; obtaining this value alone never dispatches provider work.
pub struct RuntimePrincipal {
    /// Customer derived from the validated local token.
    pub customer: IdentityId,
    /// Confidential interactive client bound to consent.
    pub client: IdentityId,
    /// Registered agent bound to the client.
    pub agent: AgentId,
    /// Customer's immutable consent record.
    pub delegation: DelegationId,
    /// Owned connection bound to consent.
    pub connection: ConnectionId,
    /// Narrowed registered local invocation scope.
    pub scope: String,
}

/// Host-owned authentication using existing current token/session checks.
pub trait AgentRuntimeAuthentication: Send + Sync {
    /// Rejects machine tokens, ordinary human tokens without delegation, stale
    /// authority and wrong audiences. Does not expose or widen introspection.
    fn authenticate_runtime(
        &self,
        request: RuntimeAuthentication<'_>,
    ) -> impl Future<Output = Result<RuntimePrincipal, ProtocolError>> + Send;
}
