use serde::{Deserialize, Serialize};

pub mod deployment;
pub mod ids;
pub mod management;
pub mod oauth;
pub mod realm;
pub mod tenant;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ApiError {
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ControlErrorResponse {
    pub error: ControlErrorBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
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
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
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
    GroupRead,
    GroupManage,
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
    pub const ALL: [Self; 42] = [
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
        Self::GroupRead,
        Self::GroupManage,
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
            Self::GroupRead => "group_read",
            Self::GroupManage => "group_manage",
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
            Self::GroupRead => "group:read",
            Self::GroupManage => "group:write",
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

    /// Short, display-safe name for administration UI. These are management permissions, never
    /// OAuth scopes or application claims.
    pub const fn title(self) -> &'static str {
        match self {
            Self::PlatformManage => "Manage Platform",
            Self::RealmRead => "View Realms",
            Self::RealmManage => "Manage Realms",
            Self::UserRead => "View Management Users",
            Self::UserManage => "Manage Management Users",
            Self::UserCredentialsManage => "Manage User Credentials",
            Self::UserSessionRead => "View User Sessions",
            Self::UserSessionRevoke => "Revoke User Sessions",
            Self::UserSessionRevokeAll => "Revoke All User Sessions",
            Self::AgentRead => "View Agents",
            Self::AgentManage => "Manage Agents",
            Self::ServiceRead => "View Services",
            Self::ServiceManage => "Manage Services",
            Self::WorkloadRead => "View Workloads",
            Self::WorkloadManage => "Manage Workloads",
            Self::ClientRead => "View Clients",
            Self::ClientManage => "Manage Clients",
            Self::GroupRead => "View Groups",
            Self::GroupManage => "Manage Groups",
            Self::ResourceRead => "View Resource Sets",
            Self::ResourceManage => "Manage Resource Sets",
            Self::RoleRead => "View Roles",
            Self::RoleManage => "Manage Roles",
            Self::GrantRead => "View Grants",
            Self::GrantManage => "Manage Grants",
            Self::PolicyRead => "View Policies",
            Self::PolicyManage => "Manage Policies",
            Self::RelationshipRead => "View Relationships",
            Self::RelationshipManage => "Manage Relationships",
            Self::DelegationRead => "View Delegations",
            Self::DelegationManage => "Manage Delegations",
            Self::DelegationRevoke => "Revoke Delegations",
            Self::ApprovalRead => "View Approvals",
            Self::ApprovalManage => "Manage Approvals",
            Self::SessionRead => "View Sessions",
            Self::SessionRevoke => "Revoke Sessions",
            Self::AuditRead => "View Audit Events",
            Self::AuthorizationDecisionRead => "View Authorization Decisions",
            Self::KeysRead => "View Signing Keys",
            Self::KeysRotate => "Rotate Signing Keys",
            Self::ConnectionRead => "View Connections",
            Self::ConnectionManage => "Manage Connections",
        }
    }

    /// Human-readable explanation used by the management-role composer.
    pub const fn description(self) -> &'static str {
        match self {
            Self::PlatformManage => "Manage deployment-wide administration across every Tenant.",
            Self::RealmRead => "View Realm configuration, lifecycle, and status.",
            Self::RealmManage => "Create, update, disable, and administer Realms.",
            Self::UserRead => "View management User membership and lifecycle information.",
            Self::UserManage => "Manage management User membership and lifecycle operations.",
            Self::UserCredentialsManage => "Manage management User credential security operations.",
            Self::UserSessionRead => "View management User session information.",
            Self::UserSessionRevoke => "Revoke individual management User sessions.",
            Self::UserSessionRevokeAll => "Revoke every active session for a management User.",
            Self::AgentRead => "View agent configuration and status.",
            Self::AgentManage => "Create and manage agents.",
            Self::ServiceRead => "View service configuration and status.",
            Self::ServiceManage => "Create and manage services.",
            Self::WorkloadRead => "View workload configuration and status.",
            Self::WorkloadManage => "Create and manage workloads.",
            Self::ClientRead => "View OAuth Client configuration and status.",
            Self::ClientManage => "Create and manage OAuth Clients.",
            Self::GroupRead => "View management and Realm Group information.",
            Self::GroupManage => "Create, update, and manage management and Realm Groups.",
            Self::ResourceRead => "View Resource Sets and their resolved coverage.",
            Self::ResourceManage => "Create, update, and manage Resource Sets.",
            Self::RoleRead => "View management Role definitions and assignments.",
            Self::RoleManage => "Create, update, assign, and revoke management Roles.",
            Self::GrantRead => "View authorization grants.",
            Self::GrantManage => "Create and manage authorization grants.",
            Self::PolicyRead => "View authorization policies.",
            Self::PolicyManage => "Create and manage authorization policies.",
            Self::RelationshipRead => "View managed relationships.",
            Self::RelationshipManage => "Create and manage relationships.",
            Self::DelegationRead => "View delegated administration.",
            Self::DelegationManage => "Create and manage delegated administration.",
            Self::DelegationRevoke => "Revoke delegated administration.",
            Self::ApprovalRead => "View approval requests and decisions.",
            Self::ApprovalManage => "Create and manage approval decisions.",
            Self::SessionRead => "View management session information.",
            Self::SessionRevoke => "Revoke management sessions.",
            Self::AuditRead => "View management audit events.",
            Self::AuthorizationDecisionRead => "View authorization decision records.",
            Self::KeysRead => "View Realm signing-key status.",
            Self::KeysRotate => "Rotate Realm signing keys.",
            Self::ConnectionRead => "View connection configuration and status.",
            Self::ConnectionManage => "Create and manage connections.",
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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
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

// Retained only while the remaining root legacy transport declarations below are being removed.
// No active API or UI route uses these identifiers.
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
string_identifier!(WorkspaceGroupId);
string_identifier!(WorkspaceGroupMemberId);
string_identifier!(ClientGroupAssignmentId);
string_identifier!(ResourceSetId);
string_identifier!(ResourceSetBindingId);
string_identifier!(GroupRoleAssignmentId);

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceGroupStatus {
    Active,
    Disabled,
}

/// How a Workspace User holds access to a Client. A User may hold both at once, so this describes
/// one path rather than the User's overall access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientAccessPath {
    /// An assignment naming the User directly.
    Direct,
    /// Membership of a Group that holds the assignment. Revoking this path means editing the Group
    /// assignment or the membership, never the User's direct assignment.
    Group {
        group_id: WorkspaceGroupId,
        group_name: String,
    },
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountSessionStatus {
    Active,
    Revoked,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSessionSummary {
    pub id: AccountSessionId,
    pub account_id: AccountId,
    pub status: AccountSessionStatus,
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
    /// `None` for built-in roles, which every Workspace shares. A custom role names its owning
    /// Workspace, so two Workspaces may define the same code without colliding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    pub permissions: Vec<ConsolePermission>,
}

/// Which resources one binding covers. `Exact` names a single resource; `All` covers every
/// resource of that kind in the Workspace, **including ones created later** — that is what makes a
/// standing "administer this workspace" grant expressible, and it means creating a Realm can widen
/// an existing assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "selector", rename_all = "snake_case")]
pub enum ResourceSetBinding {
    Exact { target: ManagementTarget },
    All { target_kind: ResourceKind },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Workspace,
    Realm,
    Client,
    Group,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSetSummary {
    pub id: ResourceSetId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub built_in: bool,
    pub revision: i64,
    pub bindings: Vec<ResourceSetBinding>,
    pub created_at: String,
    pub updated_at: String,
}

/// What a set currently resolves to. Returned before a role assignment is submitted so an
/// administrator sees the resources a grant will actually cover rather than inferring them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedResourceSet {
    pub resource_set_id: ResourceSetId,
    pub realm_ids: Vec<String>,
    pub client_ids: Vec<String>,
    pub group_ids: Vec<WorkspaceGroupId>,
    /// True when any binding uses `All`, so the set will widen as resources are created.
    pub widens_with_new_resources: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateResourceSetRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub bindings: Vec<ResourceSetBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateResourceSetRequest {
    pub expected_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bindings: Option<Vec<ResourceSetBinding>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCustomRoleRequest {
    pub code: String,
    pub name: String,
    pub permissions: Vec<ConsolePermission>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRoleAssignmentSummary {
    pub id: GroupRoleAssignmentId,
    pub workspace_id: WorkspaceId,
    pub group_id: WorkspaceGroupId,
    pub group_name: String,
    pub role_id: ManagementRoleId,
    pub resource_set_id: ResourceSetId,
    pub revision: i64,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignGroupRoleRequest {
    pub role_id: ManagementRoleId,
    pub resource_set_id: ResourceSetId,
    pub expected_group_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceUserRoleAssignmentSummary {
    pub id: ManagementAssignmentId,
    pub workspace_user_id: WorkspaceUserId,
    pub role_id: ManagementRoleId,
    /// **BREAKING**: replaces the single `target`. Targeting lives in the resource set, so one
    /// assignment can cover several resources and the collection is named and reviewable.
    pub resource_set_id: ResourceSetId,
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
pub struct WorkspaceGroupSummary {
    pub id: WorkspaceGroupId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub status: WorkspaceGroupStatus,
    pub revision: i64,
    pub member_count: i64,
    pub created_by_account_id: AccountId,
    pub created_by_workspace_user_id: WorkspaceUserId,
    pub created_at: String,
    pub updated_at: String,
    pub disabled_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceGroupMemberSummary {
    pub id: WorkspaceGroupMemberId,
    pub group_id: WorkspaceGroupId,
    pub workspace_user_id: WorkspaceUserId,
    pub display_name: String,
    pub created_by_account_id: AccountId,
    pub created_by_workspace_user_id: WorkspaceUserId,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceGroupDetail {
    pub group: WorkspaceGroupSummary,
    pub members: Vec<WorkspaceGroupMemberSummary>,
    pub client_assignments: Vec<ClientGroupAssignmentSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientGroupAssignmentSummary {
    pub id: ClientGroupAssignmentId,
    pub workspace_id: WorkspaceId,
    pub realm_id: String,
    pub client_id: String,
    pub group_id: WorkspaceGroupId,
    pub group_name: String,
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

/// One way a User reaches a Client. A listing returns one entry per path, so a User holding both a
/// direct assignment and Group-derived access appears twice — revoking the direct assignment must
/// not be presented as removing access the Group still confers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAccessEntry {
    pub workspace_user_id: WorkspaceUserId,
    pub display_name: String,
    pub path: ClientAccessPath,
    pub status: ClientUserAssignmentStatus,
    /// The assignment row conferring this path: a Client User assignment for `Direct`, a Client
    /// Group assignment for `Group`. Revocation targets this identifier.
    pub assignment_id: String,
    pub revision: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateWorkspaceGroupRequest {
    pub name: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateWorkspaceGroupRequest {
    pub expected_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGroupRevisionRequest {
    pub expected_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddWorkspaceGroupMemberRequest {
    pub workspace_user_id: WorkspaceUserId,
    pub expected_group_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClientGroupAssignmentRequest {
    pub group_id: WorkspaceGroupId,
    pub expected_group_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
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
    /// **BREAKING**: replaces `target`. A caller names a resource set rather than one resource.
    pub resource_set_id: ResourceSetId,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePermission {
    pub permission: ConsolePermission,
    pub realm_id: Option<String>,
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
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuthErrorResponse {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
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
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum LifecycleStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordCredentialStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum DpopPolicy {
    Optional,
    RequiredForAgents,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RealmSecurityConfig {
    #[serde(default)]
    pub oidc_enabled: bool,
    /// Kept serde-defaulted, and matching the same fallback `oauth.rs`/`discovery.rs` already use
    /// when this field is absent from stored JSON, so a minimal or legacy `security_config` reads
    /// identically everywhere rather than failing strict deserialization.
    #[serde(default = "default_access_token_ttl_seconds")]
    pub access_token_ttl_seconds: u32,
    /// Kept serde-defaulted so an old Realm JSON document remains readable during rollout.
    #[serde(default = "default_refresh_token_ttl_seconds")]
    pub refresh_token_ttl_seconds: u32,
    #[serde(default = "default_agent_token_ttl_seconds")]
    pub agent_token_ttl_seconds: u32,
    #[serde(default = "default_authorization_code_ttl_seconds")]
    pub authorization_code_ttl_seconds: u32,
    #[serde(default = "default_refresh_token_rotation")]
    pub refresh_token_rotation: bool,
    #[serde(default = "default_dpop_policy")]
    pub dpop_policy: DpopPolicy,
}

pub const fn default_access_token_ttl_seconds() -> u32 {
    900
}

pub const fn default_refresh_token_ttl_seconds() -> u32 {
    1_209_600
}

pub const fn default_agent_token_ttl_seconds() -> u32 {
    300
}

pub const fn default_authorization_code_ttl_seconds() -> u32 {
    60
}

pub const fn default_refresh_token_rotation() -> bool {
    true
}

pub const fn default_dpop_policy() -> DpopPolicy {
    DpopPolicy::Optional
}

impl Default for RealmSecurityConfig {
    fn default() -> Self {
        Self {
            oidc_enabled: false,
            access_token_ttl_seconds: 600,
            refresh_token_ttl_seconds: default_refresh_token_ttl_seconds(),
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
    pub created_by_account_id: Option<String>,
    pub created_by_workspace_user_id: Option<String>,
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
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum OAuthClientType {
    Public,
    Confidential,
}

/// The administrator-selected application use case. This is intentionally separate from the
/// effective OAuth protocol fields: Native and SPA clients are both public PKCE clients today.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum OAuthApplicationType {
    Native,
    #[default]
    SinglePageWeb,
    RegularWeb,
    MachineToMachine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    None,
    ClientSecretBasic,
    PrivateKeyJwt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOAuthClientRequest {
    pub name: String,
    #[serde(default)]
    pub application_type: OAuthApplicationType,
    pub client_type: OAuthClientType,
    pub token_endpoint_auth_method: ClientAuthMethod,
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub require_dpop: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOAuthClientRequest {
    pub expected_revision: i64,
    pub name: String,
    pub status: LifecycleStatus,
    pub application_type: OAuthApplicationType,
    pub client_type: OAuthClientType,
    pub token_endpoint_auth_method: ClientAuthMethod,
    pub grant_types: Vec<String>,
    pub require_pkce: bool,
    pub require_dpop: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClient {
    pub id: String,
    pub realm_id: String,
    pub workspace_id: String,
    pub created_by_account_id: Option<String>,
    pub created_by_workspace_user_id: Option<String>,
    pub name: String,
    pub application_type: OAuthApplicationType,
    pub client_type: OAuthClientType,
    pub status: LifecycleStatus,
    pub token_endpoint_auth_method: ClientAuthMethod,
    pub grant_types: Vec<String>,
    pub require_pkce: bool,
    pub require_dpop: bool,
    pub config_revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// Public, bounded data used by the Realm quick-start. It deliberately contains no credential,
/// code, verifier, or token fields so it is safe to serialize into SSR hydration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RealmOnboardingSummary {
    pub realm: RealmOnboardingRealm,
    pub endpoints: Vec<RealmProtocolEndpoint>,
    pub checklist: Vec<RealmOnboardingItem>,
    pub clients: Vec<OAuthClientOnboardingSummary>,
    pub resource_scopes: Vec<RealmResourceScopeSummary>,
    pub active_signing_key_count: u32,
    pub usable_realm_user_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RealmOnboardingRealm {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub issuer: String,
    pub status: LifecycleStatus,
    pub security: RealmSecurityConfig,
    pub revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RealmProtocolEndpoint {
    pub code: String,
    pub url: Option<String>,
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RealmOnboardingItem {
    pub code: String,
    pub state: RealmOnboardingState,
    pub explanation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum RealmOnboardingState {
    Complete,
    Incomplete,
    Blocked,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuthClientOnboardingSummary {
    pub id: String,
    pub name: String,
    pub application_type: OAuthApplicationType,
    pub status: LifecycleStatus,
    pub config_revision: i64,
    pub callback_count: u32,
    pub credential_count: u32,
    pub allowed_scope_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RealmResourceScopeSummary {
    pub resource_server_id: String,
    pub audience: String,
    pub scope_id: String,
    pub scope: String,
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
    pub created_by_account_id: Option<String>,
    pub created_by_workspace_user_id: Option<String>,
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
    pub created_by_account_id: Option<String>,
    pub created_by_workspace_user_id: Option<String>,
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
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub jwks_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub authorization_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_types_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_types_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_challenge_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_modes_supported: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub revocation_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub introspection_endpoint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct JwkSet {
    pub keys: Vec<serde_json::Value>,
}

/// OpenID Provider discovery document. Served only once a realm satisfies OIDC readiness — an
/// active signing key, ID token issuance enabled, and UserInfo implemented — so every field here
/// is present, unlike `AuthorizationServerMetadata`'s optional fields for a realm still becoming
/// ready.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OidcProviderMetadata {
    pub issuer: String,
    pub jwks_uri: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,
    pub scopes_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
}

/// The claims an ID token carries for the `openid` scope. `aud` is the single Client id the token
/// was issued to, not the resource-server audience list an access token carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    /// The moment the subject originally authenticated, not when this token was issued. A refresh
    /// carries the original grant's `auth_time` forward rather than the refresh time.
    pub auth_time: i64,
}

/// Claims returned by the UserInfo endpoint, filtered to what the presented token's granted
/// scopes permit. `sub` is always present; every other field requires its backing scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserInfoResponse {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub email_verified: Option<bool>,
}

/// RFC 7009 revocation request. `token_type_hint` is advisory only; the endpoint locates the
/// token by trying it as a refresh token regardless.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenRevocationRequest {
    pub token: SecretInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type_hint: Option<String>,
    /// Required for a public Client authenticating with the `none` method, exactly as the token
    /// endpoint requires it; a confidential Client authenticates via HTTP Basic instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// RFC 7662 introspection response. Every field beyond `active` is omitted rather than null when
/// the token is not active, so a caller cannot distinguish "expired" from "revoked" from "never
/// existed" by which fields happen to be present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenIntrospectionResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(nullable = false))]
    pub aud: Option<String>,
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
    pub actor_account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_workspace_user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_realm_subject_id: Option<String>,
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
        AccountId, AccountSessionEstablished, AccountSessionStatus, AccountStatus, AccountSummary,
        ActivateWorkspaceInvitationRequest, AuthenticateAccountRequest, BuiltInManagementRole,
        CapabilityManifest, CompleteConsoleLoginRequest, ConsoleCapability, ConsolePermission,
        ControlErrorResponse, CreatedClientSecret, Page, PasswordCredentialStatus,
        RealmSecurityConfig, SecretInput, SetAccountPasswordRequest, WorkspaceId,
    };
    use super::{
        AddWorkspaceGroupMemberRequest, ClientAccessEntry, ClientAccessPath,
        ClientUserAssignmentStatus, CreateWorkspaceGroupRequest, WorkspaceGroupId, WorkspaceUserId,
    };
    use super::{
        AuthorizationServerMetadata, IdTokenClaims, OidcProviderMetadata,
        TokenIntrospectionResponse, TokenRevocationRequest, UserInfoResponse,
    };
    use serde_json::json;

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
    fn management_secrets_are_redacted_and_role_compositions_are_explicit() {
        let secret = SecretInput("account-password".into());
        assert_eq!(
            serde_json::to_string(&secret).unwrap(),
            "\"account-password\""
        );
        assert!(!format!("{secret:?}").contains("account-password"));

        assert_eq!(
            BuiltInManagementRole::PlatformAdministrator.permissions(),
            &ConsolePermission::ALL
        );
        assert!(BuiltInManagementRole::PlatformAdministrator.permits_platform_scope());
        assert!(!BuiltInManagementRole::Auditor.permits_platform_scope());
        assert!(
            BuiltInManagementRole::Auditor
                .permissions()
                .contains(&ConsolePermission::AuditRead)
        );
        assert!(
            !BuiltInManagementRole::Auditor
                .permissions()
                .contains(&ConsolePermission::RealmManage)
        );
    }

    /// A Group listing must never let a caller distinguish "no such Group" from "a Group in
    /// another Workspace", and a Group contract carries no secret at all — so the interesting
    /// property is that these types stay transport-safe as fields are added.
    #[test]
    fn workspace_group_contracts_are_transport_safe_and_reject_unknown_fields() {
        let request: CreateWorkspaceGroupRequest =
            serde_json::from_value(json!({"name": "Engineering", "slug": "engineering"}))
                .expect("a Group is created from a name and slug alone");
        assert_eq!(request.slug, "engineering");
        assert!(request.description.is_none());

        // deny_unknown_fields keeps a typo from silently becoming a no-op.
        let typo = serde_json::from_value::<CreateWorkspaceGroupRequest>(
            json!({"name": "Engineering", "slug": "engineering", "descriptoin": "oops"}),
        );
        assert!(typo.is_err(), "an unknown field must be rejected");

        // Membership and assignment mutations both carry the Group revision they expect, so a
        // concurrent rename or disable cannot be overwritten blind.
        let add: AddWorkspaceGroupMemberRequest = serde_json::from_value(
            json!({"workspace_user_id": "wusr_1", "expected_group_revision": 3}),
        )
        .expect("member add");
        assert_eq!(add.expected_group_revision, 3);
        assert!(
            serde_json::from_value::<AddWorkspaceGroupMemberRequest>(
                json!({"workspace_user_id": "wusr_1"})
            )
            .is_err(),
            "membership changes must state the revision they expect"
        );
    }

    /// Access held through a Group is revoked by editing the Group, not the User. The wire format
    /// has to say which path an entry describes, or the console cannot direct the action.
    #[test]
    fn client_access_entries_name_the_path_that_confers_them() {
        let direct = ClientAccessEntry {
            workspace_user_id: WorkspaceUserId::from("wusr_1".to_owned()),
            display_name: "Ada".into(),
            path: ClientAccessPath::Direct,
            status: ClientUserAssignmentStatus::Active,
            assignment_id: "cua_1".into(),
            revision: 1,
            created_at: "2026-08-16T00:00:00Z".into(),
        };
        let value = serde_json::to_value(&direct).expect("serialize");
        assert_eq!(value["path"]["kind"], "direct");
        assert!(
            value["path"].get("group_id").is_none(),
            "a direct path names no Group"
        );

        let inherited = ClientAccessEntry {
            path: ClientAccessPath::Group {
                group_id: WorkspaceGroupId::from("grp_1".to_owned()),
                group_name: "Engineering".into(),
            },
            assignment_id: "cga_1".into(),
            ..direct.clone()
        };
        let value = serde_json::to_value(&inherited).expect("serialize");
        assert_eq!(value["path"]["kind"], "group");
        assert_eq!(value["path"]["group_id"], "grp_1");
        assert_eq!(value["path"]["group_name"], "Engineering");
        // The identifier to revoke differs by path; conflating them would revoke the wrong row.
        assert_ne!(direct.assignment_id, inherited.assignment_id);

        assert_eq!(
            serde_json::from_value::<ClientAccessEntry>(value).expect("round trip"),
            inherited
        );
    }

    /// `management_permission_definitions.code` enforces
    /// `^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$`. A canonical code that violates it is only caught when
    /// the seeding migration runs, so check the shape here where the codes are defined.
    #[test]
    fn canonical_permission_codes_satisfy_the_stored_code_pattern() {
        for permission in ConsolePermission::ALL {
            let code = permission.canonical_code();
            let (resource, action) = code
                .split_once(':')
                .unwrap_or_else(|| panic!("{code} is not resource:action"));
            for (part, label) in [(resource, "resource"), (action, "action")] {
                assert!(
                    part.starts_with(|c: char| c.is_ascii_lowercase()),
                    "{code}: {label} must start with a lowercase letter"
                );
                assert!(
                    part.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                    "{code}: {label} may only contain lowercase letters, digits, and underscores"
                );
            }
        }

        // Groups are administered through their own permission rather than reusing user:*, so a
        // Group administrator cannot edit Workspace Users by side effect.
        assert_eq!(ConsolePermission::GroupRead.canonical_code(), "group:read");
        assert_eq!(
            ConsolePermission::GroupManage.canonical_code(),
            "group:write"
        );
    }

    #[test]
    fn management_permission_display_metadata_is_complete() {
        for permission in ConsolePermission::ALL {
            assert!(!permission.title().is_empty());
            assert!(!permission.description().is_empty());
            assert!(
                !permission.description().contains("OAuth scope"),
                "management permission metadata must not imply an application scope"
            );
        }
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
    fn unified_account_contracts_redact_every_secret_and_reject_unknown_fields() {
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

        let activate = ActivateWorkspaceInvitationRequest {
            token: SecretInput("sentinel-invitation-token".into()),
        };
        let password = SetAccountPasswordRequest {
            expected_revision: 4,
            password: SecretInput("sentinel-password-replacement".into()),
        };

        for debug in [format!("{activate:?}"), format!("{password:?}")] {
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
    fn credential_and_session_status_wire_values_are_stable() {
        assert_eq!(
            serde_json::to_string(&PasswordCredentialStatus::Revoked).unwrap(),
            "\"revoked\""
        );
        assert_eq!(
            serde_json::to_string(&AccountSessionStatus::Active).unwrap(),
            "\"active\""
        );
        assert!(serde_json::from_str::<AccountSessionStatus>("\"pending\"").is_err());
    }

    #[test]
    fn user_role_compositions_and_capabilities_are_granular() {
        let realm_admin = BuiltInManagementRole::RealmAdministrator.permissions();
        assert!(realm_admin.contains(&ConsolePermission::UserRead));
        assert!(realm_admin.contains(&ConsolePermission::UserManage));
        assert!(realm_admin.contains(&ConsolePermission::UserCredentialsManage));
        assert!(realm_admin.contains(&ConsolePermission::UserSessionRead));
        assert!(realm_admin.contains(&ConsolePermission::UserSessionRevoke));
        assert!(realm_admin.contains(&ConsolePermission::UserSessionRevokeAll));

        let security_admin = BuiltInManagementRole::SecurityAdministrator.permissions();
        assert!(security_admin.contains(&ConsolePermission::UserRead));
        assert!(security_admin.contains(&ConsolePermission::UserCredentialsManage));
        assert!(security_admin.contains(&ConsolePermission::UserSessionRead));
        assert!(security_admin.contains(&ConsolePermission::UserSessionRevoke));
        assert!(security_admin.contains(&ConsolePermission::UserSessionRevokeAll));
        assert!(!security_admin.contains(&ConsolePermission::UserManage));

        let auditor = BuiltInManagementRole::Auditor.permissions();
        assert!(auditor.contains(&ConsolePermission::UserRead));
        assert!(auditor.contains(&ConsolePermission::UserSessionRead));
        assert!(!auditor.contains(&ConsolePermission::UserManage));
        assert!(!auditor.contains(&ConsolePermission::UserCredentialsManage));
        assert!(!auditor.contains(&ConsolePermission::UserSessionRevoke));
        assert!(!auditor.contains(&ConsolePermission::UserSessionRevokeAll));
        assert!(
            !BuiltInManagementRole::Developer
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

    #[test]
    fn authorization_server_metadata_omits_unimplemented_fields() {
        let metadata = AuthorizationServerMetadata {
            issuer: "https://idp.example.test/realms/demo".into(),
            jwks_uri: "https://idp.example.test/realms/demo/jwks.json".into(),
            authorization_endpoint: None,
            token_endpoint: None,
            response_types_supported: Vec::new(),
            grant_types_supported: Vec::new(),
            code_challenge_methods_supported: Vec::new(),
            token_endpoint_auth_methods_supported: Vec::new(),
            scopes_supported: Vec::new(),
            response_modes_supported: Vec::new(),
            revocation_endpoint: None,
            introspection_endpoint: None,
        };
        let value = serde_json::to_value(&metadata).unwrap();
        let object = value.as_object().unwrap();
        assert_eq!(
            object.len(),
            2,
            "only issuer and jwks_uri survive when nothing is ready"
        );
        assert!(object.contains_key("issuer"));
        assert!(object.contains_key("jwks_uri"));

        let ready = AuthorizationServerMetadata {
            scopes_supported: vec!["api:read".into()],
            response_modes_supported: vec!["query".into()],
            revocation_endpoint: Some("https://idp.example.test/realms/demo/oauth/revoke".into()),
            introspection_endpoint: Some(
                "https://idp.example.test/realms/demo/oauth/introspect".into(),
            ),
            ..metadata
        };
        let round_tripped: AuthorizationServerMetadata =
            serde_json::from_value(serde_json::to_value(&ready).unwrap()).unwrap();
        assert_eq!(round_tripped, ready);
    }

    #[test]
    fn oidc_and_token_lifecycle_contracts_round_trip() {
        let provider = OidcProviderMetadata {
            issuer: "https://idp.example.test/realms/demo".into(),
            jwks_uri: "https://idp.example.test/realms/demo/jwks.json".into(),
            authorization_endpoint: "https://idp.example.test/realms/demo/oauth/authorize".into(),
            token_endpoint: "https://idp.example.test/realms/demo/oauth/token".into(),
            userinfo_endpoint: "https://idp.example.test/realms/demo/oidc/userinfo".into(),
            end_session_endpoint: Some("https://idp.example.test/realms/demo/oidc/logout".into()),
            scopes_supported: vec!["openid".into(), "profile".into()],
            response_types_supported: vec!["code".into()],
            subject_types_supported: vec!["public".into()],
            id_token_signing_alg_values_supported: vec!["ES256".into()],
        };
        let round_tripped: OidcProviderMetadata =
            serde_json::from_value(serde_json::to_value(&provider).unwrap()).unwrap();
        assert_eq!(round_tripped, provider);

        let claims = IdTokenClaims {
            iss: "https://idp.example.test/realms/demo".into(),
            sub: "rusr_example".into(),
            aud: "cli_example".into(),
            exp: 2_000_000_000,
            iat: 1_999_996_400,
            auth_time: 1_999_996_000,
        };
        assert_eq!(
            serde_json::from_value::<IdTokenClaims>(serde_json::to_value(&claims).unwrap())
                .unwrap(),
            claims
        );

        let minimal_userinfo = UserInfoResponse {
            sub: "rusr_example".into(),
            ..Default::default()
        };
        let value = serde_json::to_value(&minimal_userinfo).unwrap();
        assert_eq!(
            value.as_object().unwrap().len(),
            1,
            "only sub without granted scopes"
        );

        let full_userinfo = UserInfoResponse {
            sub: "rusr_example".into(),
            name: Some("Ada Realm".into()),
            email: Some("ada@example.test".into()),
            email_verified: Some(true),
        };
        assert_eq!(
            serde_json::from_value::<UserInfoResponse>(
                serde_json::to_value(&full_userinfo).unwrap()
            )
            .unwrap(),
            full_userinfo
        );

        let revoke = TokenRevocationRequest {
            token: SecretInput("rtk_example.secret".into()),
            token_type_hint: Some("refresh_token".into()),
            client_id: Some("cli_example".into()),
        };
        assert_eq!(
            serde_json::from_value::<TokenRevocationRequest>(
                serde_json::to_value(&revoke).unwrap()
            )
            .unwrap(),
            revoke
        );

        let inactive = TokenIntrospectionResponse {
            active: false,
            scope: None,
            client_id: None,
            sub: None,
            exp: None,
            iat: None,
            aud: None,
        };
        let inactive_value = serde_json::to_value(&inactive).unwrap();
        assert_eq!(
            inactive_value.as_object().unwrap().len(),
            1,
            "an inactive token must not distinguish revoked/expired/unknown by which fields are present"
        );

        let active = TokenIntrospectionResponse {
            active: true,
            scope: Some("api:read".into()),
            client_id: Some("cli_example".into()),
            sub: Some("rusr_example".into()),
            exp: Some(2_000_000_000),
            iat: Some(1_999_996_400),
            aud: Some("https://api.example.test".into()),
        };
        assert_eq!(
            serde_json::from_value::<TokenIntrospectionResponse>(
                serde_json::to_value(&active).unwrap()
            )
            .unwrap(),
            active
        );
    }
}
