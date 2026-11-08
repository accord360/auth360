//! Connected-app administration, separate from external sign-in providers.
use crate::administration::{AdministrationError, AdministratorContext};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Safe connected-app metadata; never contains stored credentials.
pub struct Connector {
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
