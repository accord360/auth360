//! Contracts for the managed Tenant control plane.
//!
//! A Tenant is the customer ownership boundary that replaces the retired
//! Workspace. It owns Realms, management Groups, resource sets, and custom
//! roles. A global management User participates in any number of Tenants
//! through independently revocable Tenant User mappings, and never holds a
//! duplicate identity or credential per Tenant.
//!
//! Nothing in this module confers application authority: a Tenant mapping or
//! management Group grants management permissions only, never OAuth scopes or
//! Client access. Those live in [`crate::realm`].

use serde::{Deserialize, Serialize};

use crate::ConsolePermission;
use crate::SecretInput;
use crate::ids::{
    ClientId, GroupId, GroupRoleMappingId, GroupUserMappingId, RealmId, ResourceSetId, RoleId,
    TenantId, TenantInvitationId, TenantUserMappingId, UserId, UserRoleMappingId,
};
use crate::management::UserSummary;

// ---------------------------------------------------------------------------
// Tenants and membership
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantSummary {
    pub id: TenantId,
    pub name: String,
    pub slug: String,
    pub status: TenantStatus,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// The minimum a caller needs to name a Tenant it is authorized to see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantIdentitySummary {
    pub id: TenantId,
    pub name: String,
}

/// Whether a mapping carries the Tenant's immutable owner relationship.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantMembershipRole {
    Owner,
    Member,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantUserMappingStatus {
    Active,
    Revoked,
}

/// Membership of one global management User in one Tenant.
///
/// This mapping owns participation and its lifecycle — nothing else. Revoking
/// it removes only this Tenant's authority; the User keeps its identifiers,
/// credentials, sessions, and every other Tenant mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantUserMappingSummary {
    pub id: TenantUserMappingId,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub display_name: String,
    pub membership_role: TenantMembershipRole,
    pub status: TenantUserMappingStatus,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantMembershipSummary {
    pub tenant: TenantIdentitySummary,
    pub mapping: TenantUserMappingSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantUserDetail {
    pub mapping: TenantUserMappingSummary,
    pub user: UserSummary,
    pub role_mappings: Vec<UserRoleMappingSummary>,
    pub group_mappings: Vec<GroupUserMappingSummary>,
}

// ---------------------------------------------------------------------------
// Management resources and authorization context
// ---------------------------------------------------------------------------

/// A resource a management permission can apply over.
///
/// `Platform` is reachable only through the built-in platform-operator role in
/// managed mode; a Tenant-derived role never resolves to it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ManagementResource {
    Platform,
    Tenant {
        tenant_id: TenantId,
    },
    Realm {
        realm_id: RealmId,
    },
    Client {
        realm_id: RealmId,
        client_id: ClientId,
    },
    Group {
        tenant_id: TenantId,
        group_id: GroupId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Tenant,
    Realm,
    Client,
    Group,
}

/// How a User came to hold permissions over a resource.
///
/// The console shows this so an administrator can tell which relationship to
/// edit: removing a direct role mapping does not remove Group-derived
/// authority, and vice versa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementAccessSource {
    /// The built-in platform-operator role, held outside any Tenant.
    PlatformRole,
    /// The Tenant's immutable owner relationship.
    TenantOwner,
    /// A role mapped directly to the User.
    UserRoleMapping,
    /// A role mapped to a management Group the User belongs to.
    GroupRoleMapping,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementResourceAccess {
    pub resource: ManagementResource,
    pub source: ManagementAccessSource,
    pub permissions: Vec<ConsolePermission>,
}

/// The authorization context for one selected Tenant.
///
/// `authorization_revision` advances whenever a role, mapping, Group
/// membership, or owner relationship changes, so a stale context fails closed
/// at the next mutation rather than acting on withdrawn authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedTenantContext {
    pub tenant: TenantIdentitySummary,
    pub mapping: TenantUserMappingSummary,
    pub permissions: Vec<ConsolePermission>,
    pub resources: Vec<ManagementResourceAccess>,
    pub authorization_revision: i64,
}

/// Everything the management console may know about the current User.
///
/// Bounded on purpose: it names only Tenants the User is mapped to and only
/// permissions that resolve, and it carries no Realm identity at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserContext {
    pub user: UserSummary,
    pub tenants: Vec<TenantMembershipSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_tenant: Option<SelectedTenantContext>,
    /// Set in standalone mode, where authority is a direct Realm-administrator
    /// mapping with no Tenant at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_realm: Option<StandaloneRealmContext>,
    pub capability_revision: i64,
    pub user_session_revision: i64,
}

/// Authority over the one configured Realm in standalone mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneRealmContext {
    pub realm_id: RealmId,
    pub realm_name: String,
    pub permissions: Vec<ConsolePermission>,
    pub authorization_revision: i64,
}

// ---------------------------------------------------------------------------
// Roles, permissions, and resource sets
// ---------------------------------------------------------------------------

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

    /// Only the platform operator may resolve [`ManagementResource::Platform`].
    pub const fn permits_platform_scope(self) -> bool {
        matches!(self, Self::PlatformOperator)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleSummary {
    pub id: RoleId,
    pub code: String,
    pub name: String,
    pub version: i64,
    pub built_in: bool,
    pub permits_platform_scope: bool,
    /// `None` for built-in roles, which every Tenant shares. A custom role
    /// names its owning Tenant, so two Tenants may define the same code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<TenantId>,
    pub permissions: Vec<ConsolePermission>,
}

/// Which resources one selector covers.
///
/// `AllOfKind` covers every resource of that kind in the Tenant **including
/// ones created later**, which is what makes a standing "administer this
/// Tenant" grant expressible — and means creating a Realm widens an existing
/// role mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "selector", rename_all = "snake_case")]
pub enum ResourceSetSelector {
    Exact { resource: ManagementResource },
    AllOfKind { resource_kind: ResourceKind },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSetSummary {
    pub id: ResourceSetId,
    pub tenant_id: TenantId,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub built_in: bool,
    pub revision: i64,
    pub selectors: Vec<ResourceSetSelector>,
    pub created_at: String,
    pub updated_at: String,
}

/// What a resource set currently resolves to.
///
/// Returned before a role mapping is submitted so an administrator sees the
/// resources a grant will actually cover instead of inferring them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedResourceSet {
    pub resource_set_id: ResourceSetId,
    pub realm_ids: Vec<RealmId>,
    pub client_ids: Vec<ClientId>,
    pub group_ids: Vec<GroupId>,
    /// True when any selector uses `AllOfKind`, so the set widens as resources
    /// are created.
    pub widens_with_new_resources: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateResourceSetRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub selectors: Vec<ResourceSetSelector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateResourceSetRequest {
    pub expected_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selectors: Option<Vec<ResourceSetSelector>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCustomRoleRequest {
    pub code: String,
    pub name: String,
    pub permissions: Vec<ConsolePermission>,
}

/// A management role mapped directly to a management User over one resource set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRoleMappingSummary {
    pub id: UserRoleMappingId,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub role_id: RoleId,
    pub resource_set_id: ResourceSetId,
    pub revision: i64,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// A management role mapped to a management Group over one resource set. Every
/// active Group member resolves it without an individual mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRoleMappingSummary {
    pub id: GroupRoleMappingId,
    pub tenant_id: TenantId,
    pub group_id: GroupId,
    pub group_name: String,
    pub role_id: RoleId,
    pub resource_set_id: ResourceSetId,
    pub revision: i64,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapUserRoleRequest {
    pub role_id: RoleId,
    pub resource_set_id: ResourceSetId,
    pub expected_mapping_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapGroupRoleRequest {
    pub role_id: RoleId,
    pub resource_set_id: ResourceSetId,
    pub expected_group_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRoleMappingRequest {
    pub expected_revision: i64,
}

// ---------------------------------------------------------------------------
// Management Groups
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupStatus {
    Active,
    Disabled,
}

/// A Tenant-owned management Group. Its members must have an active mapping to
/// the same Tenant, and its roles confer management authority only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSummary {
    pub id: GroupId,
    pub tenant_id: TenantId,
    pub name: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub status: GroupStatus,
    pub revision: i64,
    pub member_count: i64,
    pub created_by_user_id: UserId,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupUserMappingSummary {
    pub id: GroupUserMappingId,
    pub tenant_id: TenantId,
    pub group_id: GroupId,
    pub group_name: String,
    pub user_id: UserId,
    pub display_name: String,
    pub created_by_user_id: UserId,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDetail {
    pub group: GroupSummary,
    pub members: Vec<GroupUserMappingSummary>,
    pub role_mappings: Vec<GroupRoleMappingSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGroupRequest {
    pub name: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateGroupRequest {
    pub expected_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRevisionRequest {
    pub expected_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddGroupUserMappingRequest {
    /// Names the global management User. The server checks that User has an
    /// active mapping to this Group's Tenant and does not disclose whether a
    /// User outside the Tenant exists.
    pub user_id: UserId,
    pub expected_group_revision: i64,
}

// ---------------------------------------------------------------------------
// Tenants, Realms, and invitations
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTenantRequest {
    pub name: String,
    pub slug: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectTenantRequest {
    pub tenant_id: TenantId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantLifecycleRequest {
    pub expected_revision: i64,
}

/// Ownership of one managed Realm by exactly one Tenant.
///
/// Kept as an explicit mapping rather than a column on the Realm so the
/// standalone Realm schema does not require Tenant concepts at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRealmMappingSummary {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub created_by_user_id: UserId,
    pub created_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantInvitationStatus {
    Pending,
    Activated,
    Expired,
    Revoked,
}

/// One role a Tenant invitation confers once activated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationRoleMapping {
    pub role_id: RoleId,
    pub resource_set_id: ResourceSetId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantInvitationSummary {
    pub id: TenantInvitationId,
    pub tenant_id: TenantId,
    pub email: String,
    pub intended_membership_role: TenantMembershipRole,
    pub role_mappings: Vec<InvitationRoleMapping>,
    pub status: TenantInvitationStatus,
    pub created_by_user_id: UserId,
    pub created_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTenantInvitationRequest {
    pub email: String,
    pub intended_membership_role: TenantMembershipRole,
    #[serde(default)]
    pub role_mappings: Vec<InvitationRoleMapping>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivateTenantInvitationRequest {
    pub token: SecretInput,
}

impl std::fmt::Debug for ActivateTenantInvitationRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ActivateTenantInvitationRequest")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Managed signup
// ---------------------------------------------------------------------------

/// Starts managed signup. Verification creates a management User, Tenant, and
/// Tenant User mapping in one transaction — and no Realm User.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartManagementSignupRequest {
    pub email: String,
    pub display_name: String,
    pub tenant_name: String,
    pub password: SecretInput,
}

impl std::fmt::Debug for StartManagementSignupRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StartManagementSignupRequest")
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("tenant_name", &self.tenant_name)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResendManagementSignupRequest {
    pub email: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyManagementSignupRequest {
    pub token: SecretInput,
}

impl std::fmt::Debug for VerifyManagementSignupRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifyManagementSignupRequest")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// The response to every signup or resend submission.
///
/// Deliberately says nothing more than "accepted": a caller must not learn
/// whether the email already belongs to a management User, a pending signup,
/// an invitation, or a Tenant mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementSignupSubmission {
    pub accepted: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementSignupVerification {
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<UserSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<TenantIdentitySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_handle: Option<SecretInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<SecretInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_expires_at: Option<String>,
}

impl std::fmt::Debug for ManagementSignupVerification {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ManagementSignupVerification")
            .field("verified", &self.verified)
            .field("user", &self.user)
            .field("tenant", &self.tenant)
            .field("session_handle", &"[REDACTED]")
            .field("csrf_token", &"[REDACTED]")
            .field("session_expires_at", &self.session_expires_at)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ActivateTenantInvitationRequest, AddGroupUserMappingRequest, BuiltInRole,
        ManagementResource, ManagementSignupVerification, MapUserRoleRequest, ResourceKind,
        ResourceSetSelector, StartManagementSignupRequest, TenantMembershipRole, TenantStatus,
    };
    use crate::ConsolePermission;
    use crate::SecretInput;
    use crate::ids::{GroupId, RealmId, ResourceSetId, RoleId, TenantId, UserId};
    use serde_json::json;

    /// `Platform` must stay unreachable from Tenant-derived authority, or a
    /// Tenant owner could administer the deployment.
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

    /// A Realm administrator administers a Realm; it must not gain Tenant,
    /// billing, or delegation authority by being the standalone bootstrap role.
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

    /// The resource vocabulary is Tenant-based; a Workspace resource must no
    /// longer be expressible, and every resource identifier is plane-checked.
    #[test]
    fn management_resources_use_tenant_vocabulary_and_typed_identifiers() {
        let tenant = ManagementResource::Tenant {
            tenant_id: TenantId::parse("tnt_0190f0c8b1d47c8fa1b2c3d4e5f60718").expect("tenant"),
        };
        let value = serde_json::to_value(&tenant).expect("serialize");
        assert_eq!(value["kind"], "tenant");
        assert_eq!(
            serde_json::from_value::<ManagementResource>(value).expect("round trip"),
            tenant
        );

        assert!(
            serde_json::from_value::<ManagementResource>(
                json!({"kind": "workspace", "workspace_id": "wsp_1"})
            )
            .is_err(),
            "the retired Workspace resource must not deserialize"
        );

        // A Realm resource carries a Realm identifier, not any string.
        assert!(
            serde_json::from_value::<ManagementResource>(
                json!({"kind": "realm", "realm_id": "tnt_0190f0c8b1d4"})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<ManagementResource>(
                json!({"kind": "realm", "realm_id": "rlm_0190f0c8b1d4"})
            )
            .is_ok()
        );

        assert_eq!(
            serde_json::to_string(&ResourceKind::Tenant).unwrap(),
            r#""tenant""#
        );
        assert!(serde_json::from_str::<ResourceKind>(r#""workspace""#).is_err());
    }

    /// A kind-wide selector widens as resources are created, so the wire format
    /// has to distinguish it from an exact one.
    #[test]
    fn resource_set_selectors_distinguish_exact_from_kind_wide() {
        let exact = ResourceSetSelector::Exact {
            resource: ManagementResource::Realm {
                realm_id: RealmId::parse("rlm_0190f0c8b1d47c8fa1b2c3d4e5f60718").expect("realm"),
            },
        };
        let wide = ResourceSetSelector::AllOfKind {
            resource_kind: ResourceKind::Realm,
        };

        assert_eq!(
            serde_json::to_value(&exact).expect("serialize")["selector"],
            "exact"
        );
        let wide_value = serde_json::to_value(&wide).expect("serialize");
        assert_eq!(wide_value["selector"], "all_of_kind");
        assert!(
            wide_value.get("resource").is_none(),
            "a kind-wide selector names no single resource"
        );
        assert_eq!(
            serde_json::from_value::<ResourceSetSelector>(wide_value).expect("round trip"),
            wide
        );
    }

    /// Group membership names a global User, and every mutation states the
    /// revision it expects so a concurrent change cannot be overwritten blind.
    #[test]
    fn group_and_role_mutations_are_revision_checked_and_plane_typed() {
        let add: AddGroupUserMappingRequest = serde_json::from_value(json!({
            "user_id": "usr_0190f0c8b1d47c8fa1b2c3d4e5f60718",
            "expected_group_revision": 3
        }))
        .expect("member add");
        assert_eq!(add.expected_group_revision, 3);

        assert!(
            serde_json::from_value::<AddGroupUserMappingRequest>(json!({
                "user_id": "rusr_0190f0c8b1d47c8fa1b2c3d4e5f60718",
                "expected_group_revision": 3
            }))
            .is_err(),
            "a Realm User must not be addable to a management Group"
        );
        assert!(
            serde_json::from_value::<AddGroupUserMappingRequest>(json!({
                "user_id": "usr_0190f0c8b1d47c8fa1b2c3d4e5f60718"
            }))
            .is_err(),
            "membership changes must state the revision they expect"
        );

        // A role mapping always names a resource set: there is no way to
        // express an untargeted grant.
        let mapping: MapUserRoleRequest = serde_json::from_value(json!({
            "role_id": "rol_0190f0c8b1d47c8fa1b2c3d4e5f60718",
            "resource_set_id": "rst_0190f0c8b1d47c8fa1b2c3d4e5f60718",
            "expected_mapping_revision": 1
        }))
        .expect("role mapping");
        assert_eq!(
            mapping.role_id,
            RoleId::parse("rol_0190f0c8b1d47c8fa1b2c3d4e5f60718").unwrap()
        );
        assert!(
            serde_json::from_value::<MapUserRoleRequest>(json!({
                "role_id": "rol_0190f0c8b1d47c8fa1b2c3d4e5f60718",
                "expected_mapping_revision": 1
            }))
            .is_err(),
            "a role mapping without a resource set must be rejected"
        );

        // Distinct mapping identifier types keep a Group out of a User slot.
        assert!(GroupId::parse("usr_0190f0c8b1d4").is_err());
        assert!(UserId::parse("grp_0190f0c8b1d4").is_err());
        assert!(ResourceSetId::parse("rol_0190f0c8b1d4").is_err());
    }

    #[test]
    fn signup_and_invitation_secrets_are_redacted() {
        let signup = StartManagementSignupRequest {
            email: "ada@example.com".into(),
            display_name: "Ada".into(),
            tenant_name: "Analytical Engines".into(),
            password: SecretInput("sentinel-signup-password".into()),
        };
        let activate = ActivateTenantInvitationRequest {
            token: SecretInput("sentinel-invitation-token".into()),
        };
        let verification = ManagementSignupVerification {
            verified: true,
            user: None,
            tenant: None,
            session_handle: Some(SecretInput("sentinel-signup-session".into())),
            csrf_token: Some(SecretInput("sentinel-signup-csrf".into())),
            session_expires_at: Some("later".into()),
        };

        for rendered in [
            format!("{signup:?}"),
            format!("{activate:?}"),
            format!("{verification:?}"),
        ] {
            assert!(rendered.contains("REDACTED"), "{rendered}");
            assert!(!rendered.contains("sentinel-"), "{rendered}");
        }

        // Signup names a Tenant, never a Workspace.
        assert!(
            serde_json::from_value::<StartManagementSignupRequest>(json!({
                "email": "ada@example.com",
                "display_name": "Ada",
                "workspace_name": "Analytical Engines",
                "password": "safe-value"
            }))
            .is_err()
        );
    }

    #[test]
    fn tenant_status_and_membership_wire_values_are_stable() {
        assert_eq!(
            serde_json::to_string(&TenantStatus::Active).unwrap(),
            r#""active""#
        );
        assert_eq!(
            serde_json::to_string(&TenantMembershipRole::Owner).unwrap(),
            r#""owner""#
        );
        assert!(serde_json::from_str::<TenantMembershipRole>(r#""admin""#).is_err());
    }
}
