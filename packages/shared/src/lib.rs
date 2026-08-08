use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Todo {
    pub id: Uuid,
    pub title: String,
    pub completed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTodo {
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlErrorResponse {
    pub error: ControlErrorBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlErrorBody {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_errors: Vec<FieldError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldError {
    pub field: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

impl<T> Page<T> {
    pub fn empty() -> Self {
        Self {
            items: Vec::new(),
            next_cursor: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CollectionQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuditEventQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleCapability {
    RealmManagement,
    OAuthClientManagement,
    ResourceScopeManagement,
    SigningKeyManagement,
    AuthorizationServerMetadata,
    Jwks,
    SecurityAuditQuery,
    OperatorAuthentication,
    PrincipalManagement,
    SessionManagement,
    AuthorizationManagement,
    AuthorizationExplain,
    AuthorizationDecisionLog,
    AgentRegistry,
    AgentExecution,
    DelegationManagement,
    ApprovalManagement,
    IdentityProviderConnections,
    CredentialProviderConnections,
    GlobalSearch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityManifest {
    pub api_version: String,
    pub capabilities: Vec<ConsoleCapability>,
}

impl CapabilityManifest {
    pub fn supports(&self, capability: ConsoleCapability) -> bool {
        self.capabilities.contains(&capability)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsolePermission {
    PlatformManage,
    RealmRead,
    RealmManage,
    UserRead,
    UserManage,
    AgentRead,
    AgentManage,
    ServiceRead,
    ServiceManage,
    WorkloadRead,
    WorkloadManage,
    ClientRead,
    ClientManage,
    ResourceRead,
    ResourceManage,
    RoleRead,
    RoleManage,
    GrantRead,
    GrantManage,
    PolicyRead,
    PolicyManage,
    RelationshipRead,
    RelationshipManage,
    DelegationRead,
    DelegationManage,
    DelegationRevoke,
    ApprovalRead,
    ApprovalManage,
    SessionRead,
    SessionRevoke,
    AuditRead,
    AuthorizationDecisionRead,
    KeysRead,
    KeysRotate,
    ConnectionRead,
    ConnectionManage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorAccessMode {
    DevelopmentBootstrap,
    OperatorSession,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorContext {
    pub mode: OperatorAccessMode,
    pub principal_id: Option<String>,
    pub display_name: String,
    pub realm_ids: Vec<String>,
    pub permissions: Vec<ConsolePermission>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpopPolicy {
    Optional,
    RequiredForAgents,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmSecurityConfig {
    pub oidc_enabled: bool,
    pub access_token_ttl_seconds: u32,
    pub agent_token_ttl_seconds: u32,
    pub authorization_code_ttl_seconds: u32,
    pub refresh_token_rotation: bool,
    pub dpop_policy: DpopPolicy,
}

impl Default for RealmSecurityConfig {
    fn default() -> Self {
        Self {
            oidc_enabled: false,
            access_token_ttl_seconds: 600,
            agent_token_ttl_seconds: 300,
            authorization_code_ttl_seconds: 60,
            refresh_token_rotation: true,
            dpop_policy: DpopPolicy::Optional,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRealmRequest {
    pub slug: String,
    pub name: String,
    pub issuer: String,
    #[serde(default)]
    pub security: RealmSecurityConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRealmRequest {
    pub expected_revision: i64,
    pub name: String,
    pub status: LifecycleStatus,
    pub security: RealmSecurityConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Realm {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub issuer: String,
    pub status: LifecycleStatus,
    pub security: RealmSecurityConfig,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthClientType {
    Public,
    Confidential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    None,
    ClientSecretBasic,
    PrivateKeyJwt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOAuthClientRequest {
    pub name: String,
    pub client_type: OAuthClientType,
    pub token_endpoint_auth_method: ClientAuthMethod,
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub require_dpop: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOAuthClientRequest {
    pub name: String,
    pub status: LifecycleStatus,
    pub require_dpop: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClient {
    pub id: String,
    pub realm_id: String,
    pub name: String,
    pub client_type: OAuthClientType,
    pub status: LifecycleStatus,
    pub token_endpoint_auth_method: ClientAuthMethod,
    pub grant_types: Vec<String>,
    pub require_pkce: bool,
    pub require_dpop: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddRedirectUriRequest {
    pub redirect_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectUri {
    pub id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateClientSecretRequest {
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCredentialMetadata {
    pub id: String,
    pub client_id: String,
    pub status: LifecycleStatus,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedClientSecret {
    pub credential: ClientCredentialMetadata,
    pub secret: String,
}

impl std::fmt::Debug for CreatedClientSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreatedClientSecret")
            .field("credential", &self.credential)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenProfile {
    Jwt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateResourceServerRequest {
    pub name: String,
    pub audience: String,
    #[serde(default = "default_token_profile")]
    pub token_profile: TokenProfile,
    #[serde(default)]
    pub require_dpop: bool,
}

fn default_token_profile() -> TokenProfile {
    TokenProfile::Jwt
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResourceServerRequest {
    pub name: String,
    pub status: LifecycleStatus,
    pub require_dpop: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceServer {
    pub id: String,
    pub realm_id: String,
    pub name: String,
    pub audience: String,
    pub status: LifecycleStatus,
    pub token_profile: TokenProfile,
    pub require_dpop: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateScopeRequest {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub id: String,
    pub realm_id: String,
    pub resource_server_id: String,
    pub name: String,
    pub description: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAllowedScope {
    pub client_id: String,
    pub scope_id: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningAlgorithm {
    Es256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningKeyStatus {
    Staged,
    Active,
    Retiring,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSigningKeyRequest {
    pub algorithm: SigningAlgorithm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeyMetadata {
    pub id: String,
    pub realm_id: String,
    pub kid: String,
    pub algorithm: SigningAlgorithm,
    pub status: SigningKeyStatus,
    pub public_jwk: serde_json::Value,
    pub not_before: String,
    pub sign_until: Option<String>,
    pub verify_until: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub jwks_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventRecord {
    pub id: String,
    pub realm_id: String,
    pub event_type: String,
    pub object_type: String,
    pub object_id: String,
    pub outcome: String,
    pub request_id: Option<String>,
    pub trace_id: Option<String>,
    pub metadata: serde_json::Value,
    pub occurred_at: String,
}

#[cfg(test)]
mod tests {
    use super::{
        CapabilityManifest, ConsoleCapability, ControlErrorResponse, CreatedClientSecret, Page,
        RealmSecurityConfig,
    };

    #[test]
    fn defaults_keep_oidc_disabled_and_rotation_enabled() {
        let config = RealmSecurityConfig::default();
        assert!(!config.oidc_enabled);
        assert!(config.refresh_token_rotation);
    }

    #[test]
    fn client_secret_debug_output_is_redacted() {
        let value: CreatedClientSecret = serde_json::from_str(
            r#"{"credential":{"id":"crd_x","client_id":"cli_x","status":"active","created_at":"now","expires_at":null,"revoked_at":null},"secret":"top-secret"}"#,
        )
        .unwrap();
        let debug = format!("{value:?}");
        assert!(!debug.contains("top-secret"));
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn capability_manifest_is_explicit_and_unknown_values_fail_closed() {
        let manifest: CapabilityManifest = serde_json::from_str(
            r#"{"api_version":"v1","capabilities":["realm_management","jwks"]}"#,
        )
        .unwrap();
        assert!(manifest.supports(ConsoleCapability::RealmManagement));
        assert!(!manifest.supports(ConsoleCapability::AgentRegistry));

        let unknown = serde_json::from_str::<CapabilityManifest>(
            r#"{"api_version":"v1","capabilities":["future_super_admin"]}"#,
        );
        assert!(unknown.is_err());
    }

    #[test]
    fn pages_and_extended_errors_remain_backward_compatible() {
        let page = Page::<String>::empty();
        assert!(page.items.is_empty());
        assert!(page.next_cursor.is_none());

        let error: ControlErrorResponse = serde_json::from_str(
            r#"{"error":{"code":"NOT_FOUND","message":"not found","request_id":null}}"#,
        )
        .unwrap();
        assert!(error.error.field_errors.is_empty());
        assert_eq!(error.error.current_revision, None);
    }
}
