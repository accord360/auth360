//! Browser authorization contracts; all security context stays in server-held interactions.
use crate::protocol::ProtocolError;
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Validated transport input still requires exact registered-client checks.
pub struct BeginAuthorization {
    /// Trusted directory route.
    pub directory: IdentityDirectoryId,
    /// Registered client.
    pub client: IdentityId,
    /// Explicit organization context; never inferred or switched after start.
    pub organization: Option<IdentityId>,
    /// Exact executor resource for a delegated request; absent for ordinary login.
    pub resource: Option<String>,
    /// Space-separated upstream permissions, separate from local OAuth/OIDC scopes.
    pub provider_scope: Option<String>,
    /// Registered connector selector, never an arbitrary provider URL.
    pub connector: Option<IdentityId>,
    /// Exact registered redirect.
    pub redirect_uri: String,
    /// Requested space-separated scope values.
    pub scope: String,
    /// RP state returned unchanged only to the validated redirect.
    pub state: Option<String>,
    /// Optional OIDC replay binding.
    pub nonce: Option<String>,
    /// S256 challenge; plain PKCE is never supported.
    pub challenge: String,
}
/// Server-to-server interaction proof; no unchecked identity becomes authority.
pub struct InteractionProof<'a> {
    /// Trusted directory route.
    pub directory: IdentityDirectoryId,
    /// Interaction selector, independently authenticated by the handle.
    pub id: IdentityId,
    /// Opaque handle passed only through the hosted UI's server-side state.
    pub handle: &'a str,
}
/// Safe consent projection without bearer sessions or credentials.
pub struct InteractionView {
    /// Current application requires verified passkey evidence.
    pub passkey_required: bool,
    /// Frozen organization selector, if the client requires one.
    pub organization_id: Option<IdentityId>,
    /// Display name of the registered client.
    pub client_name: String,
    /// Exact approved redirect for display, never supplied by completion calls.
    pub redirect_uri: String,
    /// Requested scopes, fixed when the authorization request was accepted.
    pub scopes: Vec<String>,
    /// Optional safe agent consent projection.
    pub delegation: Option<AgentConsentView>,
    /// Whether a current customer session has been attached.
    pub authenticated: bool,
}
/// Owned connection offered for explicit selection in native consent.
pub struct ConsentConnection {
    /// Scoped connection selector.
    pub id: IdentityId,
    /// Verified upstream subject.
    pub subject: String,
    /// Provider-proved email for display only, never identity matching.
    pub account_email: Option<String>,
    /// Current generation shown to the customer and checked on submission.
    pub generation: u64,
}
/// Safe agent consent information; never includes credentials.
pub struct AgentConsentView {
    /// True only for an enabled registered agent, never inferred from its name.
    pub is_agent: bool,
    /// Frozen developer-owned approval lifetime.
    pub authorization_duration_seconds: u32,
    /// Whether this connection retains renewable provider access in custody.
    pub retains_connection: bool,
    /// Configured service name.
    pub service: String,
    /// Exact upstream permissions approved for backend credential delivery.
    pub provider_scopes: Vec<String>,
    /// Registered agent name.
    pub name: String,
    /// Configured connector selector for an independent connection flow.
    pub connector: IdentityId,
    /// Eligible owned connections.
    pub connections: Vec<ConsentConnection>,
}
/// Explicit native-form decision; no principal, action, audience or redirect override.
#[derive(Default)]
pub struct ConsentDecision {
    /// Whether the customer approved.
    pub approve: bool,
    /// Owned connection selected from the consent page.
    pub connection: Option<IdentityId>,
    /// Generation displayed before approval.
    pub generation: Option<u64>,
    /// Legacy equality assertion only; cannot override the registered duration.
    pub duration_seconds: Option<u32>,
    /// Retired use budget; any supplied value is rejected.
    pub call_limit: Option<u32>,
}
/// API-owned nonbinding authentication eligibility for a hosted provider request.
pub enum AuthenticationEligibility {
    /// Current permitted session must enroll/use a passkey for this application.
    PasskeyRequired,
    /// Current session is eligible and can be bound.
    Ready,
    /// Unbound request requires a fresh directory customer authentication.
    ReauthenticationRequired,
    /// The registered duration cannot fit remaining customer-session authority.
    DurationUnavailable,
    /// Bound request cannot be transferred; a new attempt is necessary.
    RestartRequired {
        /// API-validated application error return.
        redirect_uri: String,
    },
}
/// Creates and completes bound interactions with current-state checks and atomic audit.
pub trait BrowserInteractions: Send + Sync {
    /// Creates short-lived state and returns only a trusted hosted-UI redirect.
    fn begin_authorization(
        &self,
        request: BeginAuthorization,
    ) -> impl Future<Output = Result<String, ProtocolError>> + Send;
    /// Reads a safe projection after opaque proof verification.
    fn interaction(
        &self,
        proof: InteractionProof<'_>,
    ) -> impl Future<Output = Result<InteractionView, ProtocolError>> + Send;
    /// Checks freshness before binding, using only verified server-side session evidence.
    fn authentication_eligibility(
        &self,
        proof: InteractionProof<'_>,
        session: &SessionToken,
    ) -> impl Future<Output = Result<AuthenticationEligibility, ProtocolError>> + Send;
    /// Binds a currently authenticated customer session; never accepts an administrator session.
    fn authenticate_interaction(
        &self,
        proof: InteractionProof<'_>,
        session: &SessionToken,
    ) -> impl Future<Output = Result<(), ProtocolError>> + Send;
    /// Approves or denies once, rechecking the same bound current session and authority.
    fn consent(
        &self,
        proof: InteractionProof<'_>,
        session: &SessionToken,
        decision: ConsentDecision,
    ) -> impl Future<Output = Result<String, ProtocolError>> + Send;
}
