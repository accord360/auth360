//! Directory agent registration never confers a customer's authority.
use crate::administration::{AdministrationError, AdministratorContext};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Safe named software actor and its explicit invocation mapping.
pub struct Agent {
    /// Directory-local registration.
    pub id: IdentityId,
    /// Recognizable customer-facing name.
    pub name: String,
    /// Confidential interactive application.
    pub client_id: IdentityId,
    /// Supported connected service.
    pub connector_id: IdentityId,
    /// Existing local action scope; registration does not grant it.
    pub scope_id: IdentityId,
    /// Exact resource audience derived from the scope's resource server.
    pub audience: String,
    /// Configured provider operation.
    pub action: String,
    /// Explicit administrator enablement.
    pub enabled: bool,
    /// Optimistic configuration revision.
    pub revision: u64,
    /// Immutable consent mapping generation.
    pub mapping_revision: u64,
}
/// Registration input references existing eligible resources without creating entitlements.
pub struct ConfigureAgent {
    /// Customer-visible bounded name.
    pub name: String,
    /// Existing confidential interactive application.
    pub client_id: IdentityId,
    /// Existing Google Calendar connector.
    pub connector_id: IdentityId,
    /// Scope already registered on the application.
    pub scope_id: IdentityId,
    /// Whether the registration may accept new consent.
    pub enabled: bool,
    /// Required for updates and absent on creation.
    pub expected_revision: Option<u64>,
}
/// Narrow administration capability, separate from customer consent and runtime use.
pub trait Agents: Send + Sync {
    /// Returns bounded setup choices for a directory-authorized administrator.
    fn agent_choices(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
    ) -> impl Future<Output = Result<AgentChoices, AdministrationError>> + Send;

    /// Lists directory-authorized registrations.
    fn agents(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
    ) -> impl Future<Output = Result<Vec<Agent>, AdministrationError>> + Send;
    /// Reads a directory-authorized registration.
    fn agent(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> impl Future<Output = Result<Agent, AdministrationError>> + Send;
    /// Commits registration and audit without changing assignments or scopes.
    fn configure_agent(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: Option<IdentityId>,
        input: ConfigureAgent,
    ) -> impl Future<Output = Result<Agent, AdministrationError>> + Send;
}

/// Display option for an existing authorized setup resource.
pub struct AgentChoice {
    /// Existing directory-local resource.
    pub id: IdentityId,
    /// Display label, never authority.
    pub name: String,
}
/// Eligible setup choices; API mutation revalidates their relationships.
pub struct AgentChoices {
    /// Confidential interactive clients with a stored secret.
    pub clients: Vec<AgentChoice>,
    /// Enabled configured connectors.
    pub connectors: Vec<AgentChoice>,
    /// Enabled resource scopes; the selected client must already allow the chosen scope.
    pub scopes: Vec<AgentChoice>,
}

/// One independently consented service mapping belonging to an agent.
pub struct AgentBinding {
    /// Connected service registration.
    pub connector_id: IdentityId,
    /// Display name of the service.
    pub name: String,
    /// Local action scope already allowed on the application.
    pub scope_id: IdentityId,
    /// Exact resource audience.
    pub audience: String,
    /// Provider action identifier.
    pub action: String,
    /// Whether new and existing invocations may use this binding.
    pub enabled: bool,
    /// Optimistic binding revision.
    pub revision: u64,
}
/// Manages service mappings without granting customer authority.
pub trait AgentBindings: Send + Sync {
    /// Lists only directory-authorized mappings for the selected agent.
    fn agent_bindings(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        agent: IdentityId,
    ) -> impl Future<Output = Result<Vec<AgentBinding>, AdministrationError>> + Send;
    /// Adds a mapping after revalidating application, scope and connector eligibility.
    fn add_agent_binding(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        agent: IdentityId,
        connector: IdentityId,
        scope: Option<IdentityId>,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
    /// Disables one mapping and revokes only its customer grants atomically.
    fn remove_agent_binding(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        agent: IdentityId,
        connector: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}

/// One supported action selected from a connected service's catalog.
pub struct SelectedAgentAction {
    /// Directory-local connector.
    pub connector_id: IdentityId,
    /// Exact adapter-supported action.
    pub action: String,
}
/// Guided registration creates credentials and mappings without customer authority.
pub struct ProvisionAgent {
    /// Customer-visible actor name.
    pub name: String,
    /// Exact backend callbacks.
    pub redirect_uris: Vec<String>,
    /// Independently consented service actions.
    pub actions: Vec<SelectedAgentAction>,
}
/// One-time provisioning result; never log or persist the raw credential.
pub struct ProvisionedAgent {
    /// Created first-class actor.
    pub agent: Agent,
    /// Fresh client credential, returned only once.
    pub secret: identity_core_application::session::token::SessionToken,
}
/// Atomic actor and client provisioning capability.
pub trait AgentProvisioning: Send + Sync {
    /// Validates all selections before committing the actor and its OAuth configuration.
    fn provision_agent(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        input: ProvisionAgent,
    ) -> impl Future<Output = Result<ProvisionedAgent, AdministrationError>> + Send;
}
