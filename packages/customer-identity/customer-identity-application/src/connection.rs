//! Customer-owned connected-service metadata; credentials never cross this boundary.
use crate::administration::AdministrationError;
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Safe connection projection for the authenticated owner.
pub struct Connection {
    /// Last confirmed interactive provider connection; generic updates do not change it.
    pub last_connected_at_seconds: Option<i64>,
    /// Successful provider credentials recorded by connection/refresh audit events.
    pub provider_tokens_obtained: u64,
    /// Successful credential deliveries, which may reuse a provider credential.
    pub access_deliveries: u64,
    /// Provider-returned email for display, not a subject key.
    pub account_email: Option<String>,
    /// Google supports a separate identity-only email label confirmation.
    pub account_label_supported: bool,
    /// Actual provider-granted permissions, independent of application approval.
    pub scopes: Vec<String>,
    /// Directory-local connection selector.
    pub id: IdentityId,
    /// Connector's display name.
    pub name: String,
    /// Connector selector, not authority.
    pub connector_id: IdentityId,
    /// Verified upstream subject, never an inferred email match.
    pub account_subject: String,
    /// Effective lifecycle state including disabled connector policy.
    pub status: String,
    /// Independently tracked upstream revocation outcome.
    pub upstream_revocation: String,
    /// Current consent generation.
    pub generation: u64,
    /// Optimistic mutation revision.
    pub revision: u64,
}
/// Eligible service name and selector, without administrator configuration.
pub struct AvailableConnector {
    /// Directory-local connector selector.
    pub id: IdentityId,
    /// Customer-visible service name.
    pub name: String,
}
/// Read capability, intentionally separate from credential custody and execution.
pub trait Connections: Send + Sync {
    /// Returns configured services allowed by current directory policy for this customer.
    fn available_connectors(
        &self,
        directory: IdentityDirectoryId,
        token: &SessionToken,
    ) -> impl Future<Output = Result<Vec<AvailableConnector>, AdministrationError>> + Send;
    /// Lists a bounded page belonging only to the currently authenticated customer.
    fn connections(
        &self,
        directory: IdentityDirectoryId,
        token: &SessionToken,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<Connection>, AdministrationError>> + Send;
    /// Non-disclosing lookup of one owned connection.
    fn connection(
        &self,
        directory: IdentityDirectoryId,
        token: &SessionToken,
        id: IdentityId,
    ) -> impl Future<Output = Result<Connection, AdministrationError>> + Send;
}

/// Server-created redirect and independent browser proof, consumed by trusted transport.
pub struct ConnectionRedirect {
    /// Fixed provider authorization destination with one-use state.
    pub authorization_url: String,
    /// HttpOnly browser binding; never render into a document.
    pub browser_proof: String,
}
/// Callback proof supplied by the trusted browser boundary; no owner selector.
pub struct ConnectionCallback<'a> {
    /// Route-selected directory.
    pub directory: IdentityDirectoryId,
    /// Route-selected connector.
    pub connector: IdentityId,
    /// Original current customer session.
    pub session: &'a SessionToken,
    /// Provider-returned one-use state.
    pub state: &'a str,
    /// Independent browser cookie.
    pub browser_proof: &'a str,
    /// Code, or absence for explicit cancellation.
    pub code: Option<&'a str>,
}
/// Personal connection consent, independent from signing in or authorizing an agent.
pub trait ConnectionAuthorization: Send + Sync {
    /// Creates one recent-session-bound authorization transaction.
    fn start_connection(
        &self,
        directory: IdentityDirectoryId,
        connector: IdentityId,
        session: &SessionToken,
        reconnect: Option<IdentityId>,
    ) -> impl Future<Output = Result<ConnectionRedirect, AdministrationError>> + Send;
    /// Consumes state once before external I/O and rechecks current authority before custody.
    fn complete_connection(
        &self,
        input: ConnectionCallback<'_>,
    ) -> impl Future<Output = Result<Option<IdentityId>, AdministrationError>> + Send;
    /// Disables local use immediately; upstream revocation is separately tracked.
    fn disconnect_connection(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        connection: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
