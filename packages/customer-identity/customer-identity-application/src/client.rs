//! Atomic client registration and one-time secret rotation capabilities.
use crate::administration::{AdministrationError, AdministratorContext};
use customer_identity_domain::client::ClientSettings;
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Safe client projection without credential verifiers or recoverable secrets.
pub struct Client {
    /// Immutable client identity, also used as the protocol client identifier.
    pub id: IdentityId,
    /// Immutable directory owner.
    pub directory: IdentityDirectoryId,
    /// Current registration.
    pub settings: ClientSettings,
    /// Whether a confidential credential has been issued.
    pub has_secret: bool,
    /// Optimistic revision covering registration and secret changes.
    pub revision: u64,
}
/// Secret material may be revealed only by the explicit rotation response.
pub struct ClientSecretIssued {
    /// Updated safe registration.
    pub client: Client,
    /// Redacted wrapper; no Debug or serialization derives on this result.
    pub secret: SessionToken,
}
/// Focused registration port with current administrator authorization and atomic audit.
pub trait ClientAdministration: Send + Sync {
    /// Creates a registration and exact scope allowances, without implicit secret issuance.
    fn create_client(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        settings: ClientSettings,
    ) -> impl Future<Output = Result<Client, AdministrationError>> + Send;
    /// Reads metadata only after current clients.read authorization.
    fn read_client(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> impl Future<Output = Result<Client, AdministrationError>> + Send;
    /// Lists a bounded UUID page.
    fn list_clients(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<Client>, AdministrationError>> + Send;
    /// Atomically replaces configuration and scope allowances at the expected revision.
    fn update_client(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        settings: ClientSettings,
    ) -> impl Future<Output = Result<Client, AdministrationError>> + Send;
    /// Retires the registration and removes live scope allowances; historical identity survives.
    fn retire_client(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
/// Credential rotation is separate from metadata reads and registration changes.
pub trait ClientSecrets: Send + Sync {
    /// Replaces the current confidential secret and returns it only after audit commits.
    fn rotate_client_secret(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<ClientSecretIssued, AdministrationError>> + Send;
}
