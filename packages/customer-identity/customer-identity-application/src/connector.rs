//! Connected-app administration, separate from external sign-in providers.
use crate::administration::{AdministrationError, AdministratorContext};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::collections::BTreeMap;
use std::future::Future;
/// Bounded public-metadata catalog search; credentials are never searchable.
pub struct ConnectorSearch {
    /// Optional persisted Connected app key in the same directory.
    pub connected_app: Option<IdentityId>,
    /// Optional fixed provider kind.
    pub kind: Option<String>,
    /// Literal case-insensitive label or immutable-key substring.
    pub query: String,
    /// Maximum records, from one through one hundred.
    pub limit: u16,
    /// Last observed immutable key in ascending order.
    pub after: Option<IdentityId>,
}
/// One authorized catalog page and complete provider counts.
pub struct ConnectorSearchPage {
    /// Persisted parent apps in this directory, including apps without configurations.
    pub connected_apps: Vec<ConnectedApp>,
    /// Safe metadata in ascending key order.
    pub items: Vec<Connector>,
    /// Continuation key when more matching records exist.
    pub next: Option<IdentityId>,
    /// All non-retired configurations by provider in this directory.
    pub provider_counts: BTreeMap<String, u64>,
}
/// Directory-owned Connected app; protocol kind does not imply a customer grant.
pub struct ConnectedApp {
    /// Immutable directory-local Connected app key.
    pub id: IdentityId,
    /// Fixed protocol adapter kind.
    pub kind: String,
    /// Recognizable Connected app name.
    pub name: String,
    /// All non-retired OAuth configurations beneath this app.
    pub configuration_count: u64,
}
/// Safe connected-app metadata; never contains stored credentials.
pub struct Connector {
    /// Immutable parent Connected app key in the same directory.
    pub connected_app_id: IdentityId,
    /// Exact provider-defined OAuth permission catalog.
    pub scopes: Vec<String>,
    /// Directory-local connector ID.
    pub id: IdentityId,
    /// Administrator-chosen display name.
    pub name: String,
    /// Provider catalog key: google_calendar, google_gmail, oauth2 or salesforce.
    pub kind: String,
    /// Non-secret immutable provider configuration encoded by the transport boundary.
    pub configuration: Option<String>,
    /// Registered upstream OAuth client identifier.
    pub client_id: String,
    /// Whether new connections may use this registration.
    pub enabled: bool,
    /// Stored-secret existence only.
    pub has_secret: bool,
    /// Optimistic configuration revision.
    pub revision: u64,
}
/// Validated at the product boundary before persistence.
pub struct ConfigureConnector {
    /// Exact provider scope catalog; defaults to the selected maintained preset.
    pub scopes: Option<Vec<String>>,
    /// Human-readable bounded name.
    pub name: String,
    /// Provider catalog key: google_calendar, google_gmail, oauth2 or salesforce.
    pub kind: String,
    /// Non-secret immutable provider configuration encoded by the transport boundary.
    pub configuration: Option<String>,
    /// Google web application's client identifier.
    pub client_id: String,
    /// Write-only replacement secret; never return or log this structure.
    pub client_secret: Option<String>,
    /// Explicit eligibility flag.
    pub enabled: bool,
    /// Required for updates, absent for creation.
    pub expected_revision: Option<u64>,
}
/// Narrow atomic administration capability.
pub trait Connectors: Send + Sync {
    /// Searches the full authorized catalog with bounded keyset pagination.
    fn search_connectors(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        search: ConnectorSearch,
    ) -> impl Future<Output = Result<ConnectorSearchPage, AdministrationError>> + Send;
    /// Lists bounded safe metadata in one authorized directory.
    fn connectors(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
    ) -> impl Future<Output = Result<Vec<Connector>, AdministrationError>> + Send;
    /// Reads one authorized registration without its credential.
    fn connector(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> impl Future<Output = Result<Connector, AdministrationError>> + Send;
    /// Creates or revises registration and audit atomically; secret is write-only.
    fn configure_connector(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: Option<IdentityId>,
        input: ConfigureConnector,
    ) -> impl Future<Output = Result<Connector, AdministrationError>> + Send;
}
