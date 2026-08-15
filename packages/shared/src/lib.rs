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
    AccountAuthentication,
    WorkspaceUserManagement,
    WorkspaceContextSelection,
    ClientUserAssignmentManagement,
    RealmUserSubjectManagement,
    WorkspaceInvitationManagement,
    // Retained only while Operator sessions can be exchanged during migration.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

impl Serialize for ConsolePermission {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.canonical_code())
    }
}

impl<'de> Deserialize<'de> for ConsolePermission {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_compatible_code(&value)
            .ok_or_else(|| serde::de::Error::custom("unknown management permission"))
    }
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

    /// Canonical public permission code for the unified Account/Workspace User model.
    ///
    /// `code()` intentionally remains the legacy database/API spelling during the
    /// compatibility window. New persistence and contracts use this value, while
    /// migration code accepts both spellings through `from_compatible_code`.
    pub const fn canonical_code(self) -> &'static str {
        match self {
            Self::PlatformManage => "platform:write",
            Self::RealmRead => "realm:read",
            Self::RealmManage => "realm:write",
            Self::UserRead => "user:read",
            Self::UserManage => "user:write",
            Self::UserCredentialsManage => "user_credentials:write",
            Self::UserSessionRead => "user_session:read",
            Self::UserSessionRevoke => "user_session:revoke",
            Self::UserSessionRevokeAll => "user_session:revoke_all",
            Self::AgentRead => "agent:read",
            Self::AgentManage => "agent:write",
            Self::ServiceRead => "service:read",
            Self::ServiceManage => "service:write",
            Self::WorkloadRead => "workload:read",
            Self::WorkloadManage => "workload:write",
            Self::ClientRead => "client:read",
            Self::ClientManage => "client:write",
            Self::ResourceRead => "resource:read",
            Self::ResourceManage => "resource:write",
            Self::RoleRead => "role:read",
            Self::RoleManage => "role:write",
            Self::GrantRead => "grant:read",
            Self::GrantManage => "grant:write",
            Self::PolicyRead => "policy:read",
            Self::PolicyManage => "policy:write",
            Self::RelationshipRead => "relationship:read",
            Self::RelationshipManage => "relationship:write",
            Self::DelegationRead => "delegation:read",
            Self::DelegationManage => "delegation:write",
            Self::DelegationRevoke => "delegation:revoke",
            Self::ApprovalRead => "approval:read",
            Self::ApprovalManage => "approval:write",
            Self::SessionRead => "session:read",
            Self::SessionRevoke => "session:revoke",
            Self::AuditRead => "audit:read",
            Self::AuthorizationDecisionRead => "authorization_decision:read",
            Self::KeysRead => "keys:read",
            Self::KeysRotate => "keys:rotate",
            Self::ConnectionRead => "connection:read",
            Self::ConnectionManage => "connection:write",
        }
    }

    pub fn from_compatible_code(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|permission| value == permission.code() || value == permission.canonical_code())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltInManagementRole {
    PlatformAdministrator,
    WorkspaceOwner,
    RealmAdministrator,
    SecurityAdministrator,
    Developer,
    AgentOperator,
    Auditor,
}

impl BuiltInManagementRole {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PlatformAdministrator => "platform_administrator",
            Self::WorkspaceOwner => "workspace_owner",
            Self::RealmAdministrator => "realm_administrator",
            Self::SecurityAdministrator => "security_administrator",
            Self::Developer => "developer",
            Self::AgentOperator => "agent_operator",
            Self::Auditor => "auditor",
        }
    }

    pub fn permissions(self) -> &'static [ConsolePermission] {
        use ConsolePermission as Permission;

        match self {
            Self::PlatformAdministrator => &ConsolePermission::ALL,
            Self::WorkspaceOwner => &ConsolePermission::ALL[1..],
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

/// Compatibility name used by Operator-era handlers during the bounded cutover.
/// New contracts and persistence use [`BuiltInManagementRole`].
pub type BuiltInOperatorRole = BuiltInManagementRole;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretInput(pub String);

impl std::fmt::Debug for SecretInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretInput([REDACTED])")
    }
}

macro_rules! string_identifier {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

string_identifier!(AccountId);
string_identifier!(AccountIdentifierId);
string_identifier!(AccountCredentialId);
string_identifier!(AccountSessionId);
string_identifier!(WorkspaceId);
string_identifier!(WorkspaceUserId);
string_identifier!(RealmSubjectId);
string_identifier!(ManagementRoleId);
string_identifier!(ManagementAssignmentId);
string_identifier!(WorkspaceInvitationId);
string_identifier!(ClientUserAssignmentId);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Active,
    Disabled,
    ClaimRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceUserStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmSubjectStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceInvitationStatus {
    Pending,
    Activated,
    Expired,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientUserAssignmentStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountIdentifierSummary {
    pub id: AccountIdentifierId,
    pub email: String,
    pub is_primary: bool,
    pub verified_at: String,
    pub disabled_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    pub id: AccountId,
    pub display_name: String,
    pub primary_email: Option<String>,
    pub status: AccountStatus,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSecuritySummary {
    pub account: AccountSummary,
    pub identifiers: Vec<AccountIdentifierSummary>,
    pub password_credential: Option<AccountPasswordCredentialSummary>,
    pub active_session_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPasswordCredentialSummary {
    pub id: AccountCredentialId,
    pub status: PasswordCredentialStatus,
    pub created_at: String,
    pub updated_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSessionSummary {
    pub id: AccountSessionId,
    pub account_id: AccountId,
    pub status: UserSessionStatus,
    pub revision: i64,
    pub authenticated_at: String,
    pub last_activity_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceUserSummary {
    pub id: WorkspaceUserId,
    pub account_id: AccountId,
    pub workspace_id: WorkspaceId,
    pub display_name: String,
    pub status: WorkspaceUserStatus,
    pub membership_role: WorkspaceMembershipRole,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceUserDetail {
    pub user: WorkspaceUserSummary,
    pub account: AccountSummary,
    pub roles: Vec<WorkspaceUserRoleAssignmentSummary>,
    pub grants: Vec<WorkspaceUserManagementGrantSummary>,
    pub realm_subjects: Vec<RealmUserSubjectSummary>,
    pub client_assignments: Vec<ClientUserAssignmentSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmUserSubjectSummary {
    pub subject_id: RealmSubjectId,
    pub realm_id: String,
    pub workspace_id: WorkspaceId,
    pub workspace_user_id: WorkspaceUserId,
    pub status: RealmSubjectStatus,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementRoleSummary {
    pub id: ManagementRoleId,
    pub code: String,
    pub name: String,
    pub version: i64,
    pub built_in: bool,
    pub permits_platform_scope: bool,
    pub permissions: Vec<ConsolePermission>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceUserRoleAssignmentSummary {
    pub id: ManagementAssignmentId,
    pub workspace_user_id: WorkspaceUserId,
    pub role_id: ManagementRoleId,
    pub target: ManagementTarget,
    pub revision: i64,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceUserManagementGrantSummary {
    pub id: ManagementAssignmentId,
    pub workspace_user_id: WorkspaceUserId,
    pub target: ManagementTarget,
    pub permissions: Vec<ConsolePermission>,
    pub status: ManagementGrantStatus,
    pub revision: i64,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceInvitationSummary {
    pub id: WorkspaceInvitationId,
    pub workspace_id: WorkspaceId,
    pub email: String,
    pub intended_membership_role: WorkspaceMembershipRole,
    pub role_ids: Vec<ManagementRoleId>,
    pub grants: Vec<InvitationManagementGrant>,
    pub status: WorkspaceInvitationStatus,
    pub created_by_account_id: AccountId,
    pub created_by_workspace_user_id: WorkspaceUserId,
    pub created_at: String,
    pub expires_at: String,
    pub activated_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationManagementGrant {
    pub target: ManagementTarget,
    pub permissions: Vec<ConsolePermission>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientUserAssignmentSummary {
    pub id: ClientUserAssignmentId,
    pub workspace_id: WorkspaceId,
    pub realm_id: String,
    pub client_id: String,
    pub workspace_user_id: WorkspaceUserId,
    pub realm_subject_id: RealmSubjectId,
    pub status: ClientUserAssignmentStatus,
    pub revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    pub created_by_account_id: AccountId,
    pub created_by_workspace_user_id: WorkspaceUserId,
    pub created_at: String,
    pub updated_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceMembershipSummary {
    pub workspace: WorkspaceIdentitySummary,
    pub user: WorkspaceUserSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceIdentitySummary {
    pub id: WorkspaceId,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedWorkspaceContext {
    pub workspace: WorkspaceIdentitySummary,
    pub user: WorkspaceUserSummary,
    pub permissions: Vec<ConsolePermission>,
    pub targets: Vec<ManagementTargetAccess>,
    pub authorization_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountContext {
    pub account: AccountSummary,
    pub workspaces: Vec<WorkspaceMembershipSummary>,
    pub selected_workspace: Option<SelectedWorkspaceContext>,
    pub capability_revision: i64,
    pub account_session_revision: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartAccountSignupRequest {
    pub email: String,
    pub display_name: String,
    pub workspace_name: String,
    pub password: SecretInput,
}

impl std::fmt::Debug for StartAccountSignupRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StartAccountSignupRequest")
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("workspace_name", &self.workspace_name)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResendAccountSignupRequest {
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyAccountSignupRequest {
    pub token: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSignupSubmission {
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSignupVerification {
    pub verified: bool,
    pub account: Option<AccountSummary>,
    pub workspace: Option<WorkspaceIdentitySummary>,
    pub session_handle: Option<SecretInput>,
    pub session_expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticateAccountRequest {
    pub email: String,
    pub password: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSessionEstablished {
    pub account: AccountSummary,
    pub session_handle: SecretInput,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveAccountSessionRequest {
    pub session_handle: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeAccountSessionRequest {
    pub session_handle: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeLegacyAccountSessionRequest {
    pub legacy_session_handle: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetAccountPasswordRequest {
    pub expected_revision: i64,
    pub password: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountLifecycleRequest {
    pub expected_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectWorkspaceRequest {
    pub workspace_id: WorkspaceId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateWorkspaceUserRequest {
    pub account_id: AccountId,
    pub display_name: String,
    pub membership_role: WorkspaceMembershipRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateWorkspaceUserRequest {
    pub expected_revision: i64,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceUserLifecycleRequest {
    pub expected_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRealmUserSubjectRequest {
    pub realm_id: String,
    pub expected_user_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignWorkspaceUserRoleRequest {
    pub role_id: ManagementRoleId,
    pub target: ManagementTarget,
    pub expected_user_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutWorkspaceUserManagementGrantRequest {
    pub target: ManagementTarget,
    pub permissions: Vec<ConsolePermission>,
    pub expected_user_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeManagementAssignmentRequest {
    pub expected_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateWorkspaceInvitationRequest {
    pub email: String,
    pub intended_membership_role: WorkspaceMembershipRole,
    #[serde(default)]
    pub role_ids: Vec<ManagementRoleId>,
    #[serde(default)]
    pub grants: Vec<InvitationManagementGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivateWorkspaceInvitationRequest {
    pub token: SecretInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClientUserAssignmentRequest {
    pub workspace_user_id: WorkspaceUserId,
    pub expected_user_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateClientUserAssignmentRequest {
    pub expected_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeClientUserAssignmentRequest {
    pub expected_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveApplicationAccessRequest {
    pub account_session_handle: SecretInput,
    pub realm_id: String,
    pub client_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationAccessResolution {
    pub workspace_user_id: WorkspaceUserId,
    pub realm_subject_id: RealmSubjectId,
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
    WorkspaceRole,
    RealmRole,
    ClientRole,
    DirectGrant,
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
        AccountId, AccountSessionEstablished, AccountStatus, AccountSummary,
        ActivateWorkspaceInvitationRequest, AuthenticateAccountRequest, BuiltInManagementRole,
        BuiltInOperatorRole, CapabilityManifest, CompleteConsoleLoginRequest,
        CompleteUserPasswordAuthenticationRequest, ConsoleCapability, ConsolePermission,
        ControlErrorResponse, CreateUserRequest, CreatedClientSecret,
        ExchangeLegacyAccountSessionRequest, OperatorContext, Page, PasswordCredentialStatus,
        PrincipalKind, PrincipalStatus, RealmSecurityConfig, SecretInput,
        SetAccountPasswordRequest, SetUserPasswordRequest, StartAccountSignupRequest,
        StartOperatorSignupRequest, UserIdentifierKind, VerifyAccountSignupRequest,
        VerifyOperatorSignupRequest, WorkspaceId,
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
    fn legacy_permissions_map_one_to_one_to_canonical_public_codes() {
        use std::collections::HashSet;

        let legacy = ConsolePermission::ALL
            .into_iter()
            .map(ConsolePermission::code)
            .collect::<HashSet<_>>();
        let canonical = ConsolePermission::ALL
            .into_iter()
            .map(ConsolePermission::canonical_code)
            .collect::<HashSet<_>>();

        assert_eq!(legacy.len(), ConsolePermission::ALL.len());
        assert_eq!(canonical.len(), ConsolePermission::ALL.len());

        for permission in ConsolePermission::ALL {
            assert_eq!(
                ConsolePermission::from_compatible_code(permission.code()),
                Some(permission)
            );
            assert_eq!(
                ConsolePermission::from_compatible_code(permission.canonical_code()),
                Some(permission)
            );
        }

        assert_eq!(ConsolePermission::RealmRead.canonical_code(), "realm:read");
        assert_eq!(
            ConsolePermission::RealmManage.canonical_code(),
            "realm:write"
        );
        assert_eq!(
            ConsolePermission::ClientRead.canonical_code(),
            "client:read"
        );
        assert_eq!(
            ConsolePermission::ClientManage.canonical_code(),
            "client:write"
        );
        assert_eq!(
            ConsolePermission::ResourceRead.canonical_code(),
            "resource:read"
        );
        assert_eq!(
            ConsolePermission::ResourceManage.canonical_code(),
            "resource:write"
        );
        assert_eq!(
            ConsolePermission::from_compatible_code("realm_manage"),
            Some(ConsolePermission::RealmManage)
        );
        assert_eq!(
            ConsolePermission::from_compatible_code("realm:write"),
            Some(ConsolePermission::RealmManage)
        );
        assert_eq!(
            ConsolePermission::from_compatible_code("realm:manage"),
            None
        );
        assert_eq!(
            serde_json::to_string(&ConsolePermission::RealmManage).unwrap(),
            r#""realm:write""#
        );
        assert_eq!(
            serde_json::from_str::<ConsolePermission>(r#""realm_manage""#).unwrap(),
            ConsolePermission::RealmManage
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
    fn unified_account_contracts_redact_every_secret_and_reject_unknown_fields() {
        let signup = StartAccountSignupRequest {
            email: "ada@example.com".into(),
            display_name: "Ada".into(),
            workspace_name: "Analytical Engines".into(),
            password: SecretInput("sentinel-signup-secret".into()),
        };
        assert!(!format!("{signup:?}").contains("sentinel-signup-secret"));
        assert!(
            serde_json::from_str::<StartAccountSignupRequest>(
                r#"{"email":"ada@example.com","display_name":"Ada","workspace_name":"Analytical Engines","password":"safe-value","is_admin":true}"#,
            )
            .is_err()
        );

        let login: AuthenticateAccountRequest = serde_json::from_str(
            r#"{"email":"ada@example.com","password":"sentinel-login-secret"}"#,
        )
        .unwrap();
        assert!(!format!("{login:?}").contains("sentinel-login-secret"));
        assert!(
            serde_json::from_str::<AuthenticateAccountRequest>(
                r#"{"email":"ada@example.com","password":"safe-value","workspace_id":"wsp_foreign"}"#,
            )
            .is_err()
        );

        let verify = VerifyAccountSignupRequest {
            token: SecretInput("sentinel-verification-token".into()),
        };
        let activate = ActivateWorkspaceInvitationRequest {
            token: SecretInput("sentinel-invitation-token".into()),
        };
        let exchange = ExchangeLegacyAccountSessionRequest {
            legacy_session_handle: SecretInput("sentinel-legacy-session".into()),
        };
        let password = SetAccountPasswordRequest {
            expected_revision: 4,
            password: SecretInput("sentinel-password-replacement".into()),
        };

        for debug in [
            format!("{verify:?}"),
            format!("{activate:?}"),
            format!("{exchange:?}"),
            format!("{password:?}"),
        ] {
            assert!(debug.contains("REDACTED"));
            assert!(!debug.contains("sentinel-"));
        }
    }

    #[test]
    fn unified_identifiers_and_session_responses_are_transport_safe() {
        let account_id = AccountId("acc_ada".into());
        let workspace_id = WorkspaceId("wsp_engines".into());
        assert_eq!(serde_json::to_string(&account_id).unwrap(), r#""acc_ada""#);
        assert_eq!(
            serde_json::from_str::<WorkspaceId>(r#""wsp_engines""#).unwrap(),
            workspace_id
        );

        let established = AccountSessionEstablished {
            account: AccountSummary {
                id: account_id,
                display_name: "Ada".into(),
                primary_email: Some("ada@example.com".into()),
                status: AccountStatus::Active,
                revision: 1,
                created_at: "now".into(),
                updated_at: "now".into(),
            },
            session_handle: SecretInput("sentinel-account-session".into()),
            expires_at: "later".into(),
        };
        let debug = format!("{established:?}");
        assert!(!debug.contains("sentinel-account-session"));
        assert!(debug.contains("REDACTED"));

        assert_eq!(
            BuiltInManagementRole::PlatformAdministrator.permissions(),
            BuiltInOperatorRole::PlatformAdministrator.permissions()
        );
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
