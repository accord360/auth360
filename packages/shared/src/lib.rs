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
    UserRead,
    UserManagement,
    UserPasswordCredentials,
    UserAuthentication,
    UserSessionRead,
    UserSessionRevocation,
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
    UserCredentialsManage,
    UserSessionRead,
    UserSessionRevoke,
    UserSessionRevokeAll,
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

impl ConsolePermission {
    pub const ALL: [Self; 40] = [
        Self::PlatformManage,
        Self::RealmRead,
        Self::RealmManage,
        Self::UserRead,
        Self::UserManage,
        Self::UserCredentialsManage,
        Self::UserSessionRead,
        Self::UserSessionRevoke,
        Self::UserSessionRevokeAll,
        Self::AgentRead,
        Self::AgentManage,
        Self::ServiceRead,
        Self::ServiceManage,
        Self::WorkloadRead,
        Self::WorkloadManage,
        Self::ClientRead,
        Self::ClientManage,
        Self::ResourceRead,
        Self::ResourceManage,
        Self::RoleRead,
        Self::RoleManage,
        Self::GrantRead,
        Self::GrantManage,
        Self::PolicyRead,
        Self::PolicyManage,
        Self::RelationshipRead,
        Self::RelationshipManage,
        Self::DelegationRead,
        Self::DelegationManage,
        Self::DelegationRevoke,
        Self::ApprovalRead,
        Self::ApprovalManage,
        Self::SessionRead,
        Self::SessionRevoke,
        Self::AuditRead,
        Self::AuthorizationDecisionRead,
        Self::KeysRead,
        Self::KeysRotate,
        Self::ConnectionRead,
        Self::ConnectionManage,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::PlatformManage => "platform_manage",
            Self::RealmRead => "realm_read",
            Self::RealmManage => "realm_manage",
            Self::UserRead => "user_read",
            Self::UserManage => "user_manage",
            Self::UserCredentialsManage => "user_credentials_manage",
            Self::UserSessionRead => "user_session_read",
            Self::UserSessionRevoke => "user_session_revoke",
            Self::UserSessionRevokeAll => "user_session_revoke_all",
            Self::AgentRead => "agent_read",
            Self::AgentManage => "agent_manage",
            Self::ServiceRead => "service_read",
            Self::ServiceManage => "service_manage",
            Self::WorkloadRead => "workload_read",
            Self::WorkloadManage => "workload_manage",
            Self::ClientRead => "client_read",
            Self::ClientManage => "client_manage",
            Self::ResourceRead => "resource_read",
            Self::ResourceManage => "resource_manage",
            Self::RoleRead => "role_read",
            Self::RoleManage => "role_manage",
            Self::GrantRead => "grant_read",
            Self::GrantManage => "grant_manage",
            Self::PolicyRead => "policy_read",
            Self::PolicyManage => "policy_manage",
            Self::RelationshipRead => "relationship_read",
            Self::RelationshipManage => "relationship_manage",
            Self::DelegationRead => "delegation_read",
            Self::DelegationManage => "delegation_manage",
            Self::DelegationRevoke => "delegation_revoke",
            Self::ApprovalRead => "approval_read",
            Self::ApprovalManage => "approval_manage",
            Self::SessionRead => "session_read",
            Self::SessionRevoke => "session_revoke",
            Self::AuditRead => "audit_read",
            Self::AuthorizationDecisionRead => "authorization_decision_read",
            Self::KeysRead => "keys_read",
            Self::KeysRotate => "keys_rotate",
            Self::ConnectionRead => "connection_read",
            Self::ConnectionManage => "connection_manage",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltInOperatorRole {
    PlatformAdministrator,
    RealmAdministrator,
    SecurityAdministrator,
    Developer,
    AgentOperator,
    Auditor,
}

impl BuiltInOperatorRole {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PlatformAdministrator => "platform_administrator",
            Self::RealmAdministrator => "realm_administrator",
            Self::SecurityAdministrator => "security_administrator",
            Self::Developer => "developer",
            Self::AgentOperator => "agent_operator",
            Self::Auditor => "auditor",
        }
    }

    pub const fn permissions(self) -> &'static [ConsolePermission] {
        use ConsolePermission as Permission;

        match self {
            Self::PlatformAdministrator => &ConsolePermission::ALL,
            Self::RealmAdministrator => &[
                Permission::RealmRead,
                Permission::RealmManage,
                Permission::UserRead,
                Permission::UserManage,
                Permission::UserCredentialsManage,
                Permission::UserSessionRead,
                Permission::UserSessionRevoke,
                Permission::UserSessionRevokeAll,
                Permission::ClientRead,
                Permission::ClientManage,
                Permission::ResourceRead,
                Permission::ResourceManage,
                Permission::KeysRead,
                Permission::AuditRead,
            ],
            Self::SecurityAdministrator => &[
                Permission::RealmRead,
                Permission::UserRead,
                Permission::UserCredentialsManage,
                Permission::UserSessionRead,
                Permission::UserSessionRevoke,
                Permission::UserSessionRevokeAll,
                Permission::RoleRead,
                Permission::RoleManage,
                Permission::SessionRead,
                Permission::SessionRevoke,
                Permission::AuditRead,
                Permission::KeysRead,
                Permission::KeysRotate,
            ],
            Self::Developer => &[
                Permission::RealmRead,
                Permission::ClientRead,
                Permission::ClientManage,
                Permission::ResourceRead,
                Permission::ResourceManage,
            ],
            Self::AgentOperator => &[
                Permission::RealmRead,
                Permission::AgentRead,
                Permission::AgentManage,
                Permission::SessionRead,
                Permission::SessionRevoke,
            ],
            Self::Auditor => &[
                Permission::RealmRead,
                Permission::UserRead,
                Permission::UserSessionRead,
                Permission::ClientRead,
                Permission::ResourceRead,
                Permission::RoleRead,
                Permission::SessionRead,
                Permission::AuditRead,
                Permission::KeysRead,
            ],
        }
    }

    pub const fn permits_platform_scope(self) -> bool {
        matches!(self, Self::PlatformAdministrator)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretInput(pub String);

impl std::fmt::Debug for SecretInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretInput([REDACTED])")
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartOperatorSignupRequest {
    pub email: String,
    pub display_name: String,
    pub workspace_name: String,
    pub password: SecretInput,
}

impl std::fmt::Debug for StartOperatorSignupRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StartOperatorSignupRequest")
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("workspace_name", &self.workspace_name)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResendOperatorSignupRequest {
    pub email: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyOperatorSignupRequest {
    pub token: SecretInput,
}

impl std::fmt::Debug for VerifyOperatorSignupRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifyOperatorSignupRequest")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorSignupSubmission {
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorSignupVerification {
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitializeOperatorRequest {
    pub login_name: String,
    pub display_name: String,
    pub password: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPrincipal {
    pub id: String,
    pub login_name: String,
    pub display_name: String,
    pub status: LifecycleStatus,
    pub revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorSessionSummary {
    pub id: String,
    pub operator_id: String,
    pub client_id: String,
    pub realm_id: String,
    pub revision: i64,
    pub expires_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorRoleSummary {
    pub id: String,
    pub code: String,
    pub name: String,
    pub version: i64,
    pub built_in: bool,
    pub permits_platform_scope: bool,
    pub permissions: Vec<ConsolePermission>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorRoleAssignment {
    pub id: String,
    pub operator_id: String,
    pub role_id: String,
    pub realm_id: Option<String>,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePermission {
    pub permission: ConsolePermission,
    pub realm_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapHandoff {
    pub operator: OperatorPrincipal,
    pub completed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticateInteractionRequest {
    pub interaction: SecretInput,
    pub login_name: String,
    pub password: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionCompletion {
    pub redirect_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthErrorResponse {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    #[serde(default)]
    pub code: Option<SecretInput>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub code_verifier: Option<SecretInput>,
    #[serde(default)]
    pub refresh_token: Option<SecretInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: SecretInput,
    pub token_type: String,
    pub expires_in: u32,
    pub refresh_token: SecretInput,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartConsoleLoginRequest {
    pub state: SecretInput,
    pub pkce_verifier: SecretInput,
    pub redirect_uri: String,
    pub return_to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleLoginStart {
    pub pending_handle: SecretInput,
    pub authorization_url: String,
    pub expires_in: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompleteConsoleLoginRequest {
    pub pending_handle: SecretInput,
    pub state: SecretInput,
    pub code: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleSessionEstablished {
    pub session_handle: SecretInput,
    pub csrf_token: SecretInput,
    pub return_to: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveConsoleSessionRequest {
    pub session_handle: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleSessionResolution {
    pub access_token: SecretInput,
    pub token_type: String,
    pub expires_in: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeConsoleSessionRequest {
    pub session_handle: SecretInput,
    pub csrf_token: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutResult {
    pub logged_out: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorRealmAccess {
    pub realm_id: String,
    pub permissions: Vec<ConsolePermission>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMembershipRole {
    Owner,
    Member,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSummary {
    pub id: String,
    pub name: String,
    pub role: WorkspaceMembershipRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ManagementTarget {
    Platform,
    Workspace { workspace_id: String },
    Realm { realm_id: String },
    Client { realm_id: String, client_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementAccessSource {
    PlatformRole,
    WorkspaceOwner,
    RealmGrant,
    ClientGrant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementTargetAccess {
    pub target: ManagementTarget,
    pub source: ManagementAccessSource,
    pub permissions: Vec<ConsolePermission>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementGrantStatus {
    Active,
    Pending,
    Expired,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutManagementAccessGrantRequest {
    pub email: String,
    pub permissions: Vec<ConsolePermission>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateManagementAccessGrantRequest {
    pub permissions: Vec<ConsolePermission>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAccessGrantSummary {
    pub id: String,
    pub email: String,
    pub target: ManagementTarget,
    pub permissions: Vec<ConsolePermission>,
    pub status: ManagementGrantStatus,
    pub created_at: String,
    pub expires_at: Option<String>,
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
    #[serde(default)]
    pub realms: Vec<OperatorRealmAccess>,
    #[serde(default)]
    pub capability_revision: i64,
    #[serde(default)]
    pub authorization_revision: i64,
    #[serde(default)]
    pub session_revision: i64,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceSummary>,
    #[serde(default)]
    pub targets: Vec<ManagementTargetAccess>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserIdentifierKind {
    Email,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordCredentialStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserIdentifierSummary {
    pub id: String,
    pub kind: UserIdentifierKind,
    pub value: String,
    pub is_primary: bool,
    pub verified_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub disabled_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSummary {
    pub id: String,
    pub realm_id: String,
    pub kind: PrincipalKind,
    pub display_name: String,
    pub primary_identifier: UserIdentifierSummary,
    pub status: PrincipalStatus,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDetail {
    pub id: String,
    pub realm_id: String,
    pub kind: PrincipalKind,
    pub display_name: String,
    pub identifiers: Vec<UserIdentifierSummary>,
    pub status: PrincipalStatus,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserCollectionQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<PrincipalStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserRequest {
    pub display_name: String,
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_password: Option<SecretInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    pub expected_revision: i64,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserLifecycleRequest {
    pub expected_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserIdentifierRequest {
    pub expected_revision: i64,
    pub kind: UserIdentifierKind,
    pub value: String,
    #[serde(default)]
    pub make_primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserIdentifierRequest {
    pub expected_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default)]
    pub make_primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveUserIdentifierRequest {
    pub expected_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordCredentialSummary {
    pub id: String,
    pub user_id: String,
    pub status: PasswordCredentialStatus,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetUserPasswordRequest {
    pub expected_revision: i64,
    pub password: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeUserCredentialRequest {
    pub expected_revision: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserAuthenticationMethod {
    Password,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserSessionStatus {
    Active,
    Revoked,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartUserAuthenticationRequest {
    pub realm_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAuthenticationInteraction {
    pub interaction: SecretInput,
    pub realm_id: String,
    pub realm_name: String,
    pub login_url: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteUserPasswordAuthenticationRequest {
    pub interaction: SecretInput,
    pub email: String,
    pub password: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSessionEstablished {
    pub session: UserSessionSummary,
    pub session_handle: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveUserSessionRequest {
    pub session_handle: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSessionResolution {
    pub session_id: String,
    pub realm_id: String,
    pub user_id: String,
    pub authentication_method: UserAuthenticationMethod,
    pub authenticated_at: String,
    pub absolute_expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSessionSummary {
    pub id: String,
    pub realm_id: String,
    pub user_id: String,
    pub authentication_method: UserAuthenticationMethod,
    pub status: UserSessionStatus,
    pub revision: i64,
    pub authenticated_at: String,
    pub last_activity_at: String,
    pub idle_expires_at: String,
    pub absolute_expires_at: String,
    pub revoked_at: Option<String>,
    pub revocation_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserSessionCollectionQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<UserSessionStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSessionRevocationResult {
    pub revoked_count: u64,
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
    #[serde(default = "legacy_workspace_id")]
    pub workspace_id: String,
    pub slug: String,
    pub name: String,
    pub issuer: String,
    #[serde(default)]
    pub security: RealmSecurityConfig,
}

fn legacy_workspace_id() -> String {
    "wsp_legacy_platform".into()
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
    pub workspace_id: String,
    pub created_by_operator_id: Option<String>,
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
    pub workspace_id: String,
    pub created_by_operator_id: Option<String>,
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
    pub workspace_id: String,
    pub created_by_operator_id: Option<String>,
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
    pub workspace_id: String,
    pub created_by_operator_id: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_types_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_types_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_challenge_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_endpoint_auth_methods_supported: Vec<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_operator_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    pub metadata: serde_json::Value,
    pub occurred_at: String,
}

#[cfg(test)]
mod tests {
    use super::{
        BuiltInOperatorRole, CapabilityManifest, CompleteConsoleLoginRequest,
        CompleteUserPasswordAuthenticationRequest, ConsoleCapability, ConsolePermission,
        ControlErrorResponse, CreateUserRequest, CreatedClientSecret, OperatorContext, Page,
        PasswordCredentialStatus, PrincipalKind, PrincipalStatus, RealmSecurityConfig, SecretInput,
        SetUserPasswordRequest, StartOperatorSignupRequest, UserIdentifierKind,
        VerifyOperatorSignupRequest,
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
    fn operator_secrets_are_redacted_and_role_compositions_are_explicit() {
        let secret = SecretInput("operator-password".into());
        assert_eq!(
            serde_json::to_string(&secret).unwrap(),
            "\"operator-password\""
        );
        assert!(!format!("{secret:?}").contains("operator-password"));

        assert_eq!(
            BuiltInOperatorRole::PlatformAdministrator.permissions(),
            &ConsolePermission::ALL
        );
        assert!(BuiltInOperatorRole::PlatformAdministrator.permits_platform_scope());
        assert!(!BuiltInOperatorRole::Auditor.permits_platform_scope());
        assert!(
            BuiltInOperatorRole::Auditor
                .permissions()
                .contains(&ConsolePermission::AuditRead)
        );
        assert!(
            !BuiltInOperatorRole::Auditor
                .permissions()
                .contains(&ConsolePermission::RealmManage)
        );
    }

    #[test]
    fn signup_contracts_redact_secrets_and_remain_strict() {
        let request = StartOperatorSignupRequest {
            email: "ada@example.com".into(),
            display_name: "Ada".into(),
            workspace_name: "Ada Labs".into(),
            password: SecretInput("sentinel-signup-password".into()),
        };
        assert!(!format!("{request:?}").contains("sentinel-signup-password"));
        let serialized = serde_json::to_string(&request).unwrap();
        assert!(serialized.contains("sentinel-signup-password"));
        assert!(
            serde_json::from_str::<StartOperatorSignupRequest>(
                r#"{"email":"ada@example.com","display_name":"Ada","workspace_name":"Ada Labs","password":"safe-password-value","admin":true}"#,
            )
            .is_err()
        );
        let verify = VerifyOperatorSignupRequest {
            token: SecretInput("vfy.one-time-secret".into()),
        };
        assert!(!format!("{verify:?}").contains("one-time-secret"));
    }

    #[test]
    fn older_operator_contexts_default_new_ownership_fields_without_broadening_access() {
        let context: OperatorContext = serde_json::from_str(
            r#"{"mode":"operator_session","principal_id":"opr_old","display_name":"Old operator","realm_ids":[],"permissions":[],"realms":[],"capability_revision":2,"authorization_revision":1,"session_revision":1}"#,
        )
        .unwrap();
        assert!(context.workspaces.is_empty());
        assert!(context.targets.is_empty());
    }

    #[test]
    fn user_authentication_requests_redact_secrets_and_reject_unknown_fields() {
        let request: CompleteUserPasswordAuthenticationRequest = serde_json::from_str(
            r#"{"interaction":"uai.secret","email":"person@example.com","password":"correct horse battery"}"#,
        )
        .unwrap();
        let debug = format!("{request:?}");
        assert!(!debug.contains("correct horse battery"));
        assert!(!debug.contains("uai.secret"));
        assert!(debug.matches("REDACTED").count() >= 2);
        assert!(
            serde_json::from_str::<CompleteUserPasswordAuthenticationRequest>(
                r#"{"interaction":"uai.secret","email":"person@example.com","password":"correct horse battery","unexpected":true}"#,
            )
            .is_err()
        );
    }

    #[test]
    fn console_session_contract_secrets_are_redacted_in_debug_output() {
        let request = CompleteConsoleLoginRequest {
            pending_handle: SecretInput("cla_pending-secret".into()),
            state: SecretInput("state-secret".into()),
            code: SecretInput("cod_one-time-secret".into()),
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("pending-secret"));
        assert!(!debug.contains("state-secret"));
        assert!(!debug.contains("one-time-secret"));
        assert_eq!(
            serde_json::from_str::<CompleteConsoleLoginRequest>(
                &serde_json::to_string(&request).unwrap()
            )
            .unwrap(),
            request
        );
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
    fn user_contracts_are_explicit_and_password_debug_is_redacted() {
        let request = CreateUserRequest {
            display_name: "Ada Lovelace".into(),
            email: "Ada@Example.test".into(),
            initial_password: Some(SecretInput("sentinel-user-password".into())),
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("sentinel-user-password"));
        assert!(debug.contains("REDACTED"));

        let set = SetUserPasswordRequest {
            expected_revision: 2,
            password: SecretInput("sentinel-replacement-password".into()),
        };
        assert!(!format!("{set:?}").contains("sentinel-replacement-password"));

        assert_eq!(
            serde_json::to_string(&PrincipalKind::User).unwrap(),
            "\"user\""
        );
        assert_eq!(
            serde_json::to_string(&PrincipalStatus::Disabled).unwrap(),
            "\"disabled\""
        );
        assert_eq!(
            serde_json::to_string(&UserIdentifierKind::Email).unwrap(),
            "\"email\""
        );
        assert_eq!(
            serde_json::to_string(&PasswordCredentialStatus::Revoked).unwrap(),
            "\"revoked\""
        );
        assert!(serde_json::from_str::<PrincipalKind>("\"service\"").is_err());
    }

    #[test]
    fn user_role_compositions_and_capabilities_are_granular() {
        let realm_admin = BuiltInOperatorRole::RealmAdministrator.permissions();
        assert!(realm_admin.contains(&ConsolePermission::UserRead));
        assert!(realm_admin.contains(&ConsolePermission::UserManage));
        assert!(realm_admin.contains(&ConsolePermission::UserCredentialsManage));
        assert!(realm_admin.contains(&ConsolePermission::UserSessionRead));
        assert!(realm_admin.contains(&ConsolePermission::UserSessionRevoke));
        assert!(realm_admin.contains(&ConsolePermission::UserSessionRevokeAll));

        let security_admin = BuiltInOperatorRole::SecurityAdministrator.permissions();
        assert!(security_admin.contains(&ConsolePermission::UserRead));
        assert!(security_admin.contains(&ConsolePermission::UserCredentialsManage));
        assert!(security_admin.contains(&ConsolePermission::UserSessionRead));
        assert!(security_admin.contains(&ConsolePermission::UserSessionRevoke));
        assert!(security_admin.contains(&ConsolePermission::UserSessionRevokeAll));
        assert!(!security_admin.contains(&ConsolePermission::UserManage));

        let auditor = BuiltInOperatorRole::Auditor.permissions();
        assert!(auditor.contains(&ConsolePermission::UserRead));
        assert!(auditor.contains(&ConsolePermission::UserSessionRead));
        assert!(!auditor.contains(&ConsolePermission::UserManage));
        assert!(!auditor.contains(&ConsolePermission::UserCredentialsManage));
        assert!(!auditor.contains(&ConsolePermission::UserSessionRevoke));
        assert!(!auditor.contains(&ConsolePermission::UserSessionRevokeAll));
        assert!(
            !BuiltInOperatorRole::Developer
                .permissions()
                .contains(&ConsolePermission::UserRead)
        );

        let manifest = CapabilityManifest {
            api_version: "v1".into(),
            capabilities: vec![
                ConsoleCapability::UserRead,
                ConsoleCapability::UserManagement,
                ConsoleCapability::UserPasswordCredentials,
            ],
        };
        assert!(manifest.supports(ConsoleCapability::UserRead));
        assert!(manifest.supports(ConsoleCapability::UserManagement));
        assert!(manifest.supports(ConsoleCapability::UserPasswordCredentials));
        assert!(!manifest.supports(ConsoleCapability::PrincipalManagement));

        let session_manifest = CapabilityManifest {
            api_version: "v1".into(),
            capabilities: vec![
                ConsoleCapability::UserAuthentication,
                ConsoleCapability::UserSessionRead,
                ConsoleCapability::UserSessionRevocation,
            ],
        };
        assert!(session_manifest.supports(ConsoleCapability::UserAuthentication));
        assert!(session_manifest.supports(ConsoleCapability::UserSessionRead));
        assert!(session_manifest.supports(ConsoleCapability::UserSessionRevocation));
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
