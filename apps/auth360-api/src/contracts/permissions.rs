//! Management permission vocabulary, built-in roles and isolated Realm permission codes.

use serde::{Deserialize, Serialize};

const MAX_PERMISSION_CODE_LEN: usize = 128;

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

    /// Canonical public management permission code.
    ///
    /// `code()` intentionally remains the legacy database/API spelling during the
    /// compatibility path. Persistence and contracts use this value, while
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

/// Immutable roles Auth360 defines itself.
///
/// `PlatformOperator` exists only in managed mode and is what a managed
/// bootstrap User receives; it creates no Tenant. `RealmAdministrator` is what
/// a standalone bootstrap User receives directly over its one Realm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltInRole {
    PlatformOperator,
    TenantOwner,
    RealmAdministrator,
    SecurityAdministrator,
    Developer,
    Auditor,
}

impl BuiltInRole {
    pub const ALL: [Self; 6] = [
        Self::PlatformOperator,
        Self::TenantOwner,
        Self::RealmAdministrator,
        Self::SecurityAdministrator,
        Self::Developer,
        Self::Auditor,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::PlatformOperator => "platform_operator",
            Self::TenantOwner => "tenant_owner",
            Self::RealmAdministrator => "realm_administrator",
            Self::SecurityAdministrator => "security_administrator",
            Self::Developer => "developer",
            Self::Auditor => "auditor",
        }
    }

    pub fn permissions(self) -> &'static [ConsolePermission] {
        use ConsolePermission as Permission;

        match self {
            Self::PlatformOperator => &ConsolePermission::ALL,
            // Everything except platform authority: a Tenant owner administers
            // its own Tenant and cannot reach another Tenant or the platform.
            Self::TenantOwner => &ConsolePermission::ALL[1..],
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
                Permission::GroupRead,
                Permission::GroupManage,
                Permission::RoleRead,
                Permission::RoleManage,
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
            Self::Auditor => &[
                Permission::RealmRead,
                Permission::UserRead,
                Permission::UserSessionRead,
                Permission::ClientRead,
                Permission::ResourceRead,
                Permission::RoleRead,
                Permission::GroupRead,
                Permission::SessionRead,
                Permission::AuditRead,
                Permission::KeysRead,
            ],
        }
    }

    /// Only the platform operator may resolve deployment-wide platform authority.
    pub const fn permits_platform_scope(self) -> bool {
        matches!(self, Self::PlatformOperator)
    }
}

/// A Realm-defined application permission code.
///
/// Realm roles may be composed only from application permissions, so this type
/// rejects anything that collides with the Auth360 management vocabulary. That
/// makes "a management permission was added to a Realm role" fail at the wire
/// boundary rather than depending on every handler remembering to check.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[derive(utoipa::ToSchema)]
pub struct RealmPermissionCode(String);

impl RealmPermissionCode {
    pub fn parse(value: impl Into<String>) -> Result<Self, RealmPermissionCodeError> {
        let value = value.into();

        if value.len() > MAX_PERMISSION_CODE_LEN {
            return Err(RealmPermissionCodeError::Malformed);
        }
        let Some((resource, action)) = value.split_once(':') else {
            return Err(RealmPermissionCodeError::Malformed);
        };
        for segment in [resource, action] {
            let mut bytes = segment.bytes();
            let starts_valid = bytes.next().is_some_and(|byte| byte.is_ascii_lowercase());
            if !starts_valid
                || !bytes
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            {
                return Err(RealmPermissionCodeError::Malformed);
            }
        }

        // The management vocabulary is reserved in both its canonical and its
        // legacy spelling, so neither can be smuggled into a Realm role.
        if ConsolePermission::from_compatible_code(&value).is_some() {
            return Err(RealmPermissionCodeError::ManagementPermission);
        }

        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for RealmPermissionCode {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RealmPermissionCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::str::FromStr for RealmPermissionCode {
    type Err = RealmPermissionCodeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl<'de> Deserialize<'de> for RealmPermissionCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(value).map_err(serde::de::Error::custom)
    }
}

/// Why a Realm permission code was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealmPermissionCodeError {
    /// Not of the form `resource:action` with lowercase ASCII segments.
    Malformed,
    /// Reserved: this code names an Auth360 management permission.
    ManagementPermission,
}

impl std::fmt::Display for RealmPermissionCodeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => formatter.write_str(
                "application permission codes must look like `resource:action` \
                 using lowercase letters, digits, and underscores",
            ),
            Self::ManagementPermission => formatter.write_str(
                "this code names an Auth360 management permission and cannot be \
                 part of a Realm application role",
            ),
        }
    }
}

impl std::error::Error for RealmPermissionCodeError {}

#[cfg(test)]
mod tests {
    use super::*;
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
        // Group administrator cannot edit management Users by side effect.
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
    fn only_the_platform_operator_reaches_platform_scope() {
        assert!(BuiltInRole::PlatformOperator.permits_platform_scope());
        for role in BuiltInRole::ALL {
            if role != BuiltInRole::PlatformOperator {
                assert!(
                    !role.permits_platform_scope(),
                    "{} must not reach platform scope",
                    role.code()
                );
            }
        }

        // The Tenant owner holds everything except platform authority.
        let owner = BuiltInRole::TenantOwner.permissions();
        assert!(!owner.contains(&ConsolePermission::PlatformManage));
        assert!(owner.contains(&ConsolePermission::RealmManage));
        assert_eq!(owner.len(), ConsolePermission::ALL.len() - 1);
        assert_eq!(
            BuiltInRole::PlatformOperator.permissions(),
            &ConsolePermission::ALL
        );
    }

    #[test]
    fn realm_administrator_authority_stays_bounded() {
        let realm_admin = BuiltInRole::RealmAdministrator.permissions();
        assert!(realm_admin.contains(&ConsolePermission::RealmManage));
        assert!(realm_admin.contains(&ConsolePermission::ClientManage));
        assert!(realm_admin.contains(&ConsolePermission::UserManage));
        assert!(!realm_admin.contains(&ConsolePermission::PlatformManage));
        assert!(!realm_admin.contains(&ConsolePermission::DelegationManage));

        let auditor = BuiltInRole::Auditor.permissions();
        assert!(auditor.contains(&ConsolePermission::AuditRead));
        assert!(!auditor.contains(&ConsolePermission::UserManage));
        assert!(!auditor.contains(&ConsolePermission::KeysRotate));

        // Role codes are stored, so their spelling is a contract.
        assert_eq!(BuiltInRole::PlatformOperator.code(), "platform_operator");
        assert_eq!(BuiltInRole::TenantOwner.code(), "tenant_owner");
    }

    #[test]
    fn management_permission_codes_cannot_become_application_permissions() {
        for permission in ConsolePermission::ALL {
            for code in [permission.code(), permission.canonical_code()] {
                // The legacy spelling has no colon, so it fails as malformed;
                // the canonical one is explicitly reserved. Either way it is
                // rejected, which is the property that matters.
                let error = RealmPermissionCode::parse(code)
                    .expect_err("management codes must be unusable in a Realm role");
                if code.contains(':') {
                    assert_eq!(
                        error,
                        RealmPermissionCodeError::ManagementPermission,
                        "{code} must be reserved, not merely malformed"
                    );
                }
            }
        }

        // A Realm's own vocabulary is unaffected.
        for accepted in ["invoices:read", "invoices:write", "report_v2:export"] {
            assert_eq!(
                RealmPermissionCode::parse(accepted)
                    .expect("an application code is accepted")
                    .as_str(),
                accepted
            );
        }
    }

    #[test]
    fn malformed_application_permission_codes_fail_closed() {
        for rejected in [
            "",
            "invoices",
            "invoices:",
            ":read",
            "Invoices:read",
            "invoices:Read",
            "invoices read",
            "invoices:read:write",
            "1invoices:read",
        ] {
            assert_eq!(
                RealmPermissionCode::parse(rejected),
                Err(RealmPermissionCodeError::Malformed),
                "`{rejected}` must be rejected"
            );
        }
        assert!(RealmPermissionCode::parse("a".repeat(129) + ":read").is_err());

        // Deserialization enforces the same rule, so a role cannot be created
        // with a reserved code by posting JSON directly.
        assert!(serde_json::from_str::<RealmPermissionCode>(r#""realm:write""#).is_err());
        assert!(serde_json::from_str::<RealmPermissionCode>(r#""invoices:read""#).is_ok());
    }
}
