//! Contracts for Realm-local application identity and authorization.
//!
//! A Realm User belongs to exactly one Realm and owns its identifiers,
//! credentials, sessions, and lifecycle there. The same email registered in two
//! Realms produces two unrelated Users, and a credential valid in one Realm is
//! invalid in every other. Nothing here references a management User, a Tenant,
//! or a Tenant mapping as an *identity* — the only management identifier that
//! appears is `created_by_user_id`, which attributes an administrative action
//! to the administrator who performed it.
//!
//! Realm roles and permissions are Realm-defined and never overlap the Auth360
//! management vocabulary; see [`RealmPermissionCode`].

use serde::{Deserialize, Serialize};

use crate::SecretInput;
use crate::ids::{
    ClientGroupMappingId, ClientId, ClientUserMappingId, RealmGroupId, RealmGroupRoleMappingId,
    RealmGroupUserMappingId, RealmId, RealmRoleId, RealmUserCredentialId, RealmUserId,
    RealmUserIdentifierId, RealmUserRoleMappingId, RealmUserSessionId, UserId,
};
use crate::{ConsolePermission, PasswordCredentialStatus};

// ---------------------------------------------------------------------------
// Realm Users
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmUserStatus {
    Active,
    Disabled,
    /// A Realm User migrated from a credential-free Realm subject. It cannot
    /// authenticate at all until a verified recovery flow establishes a
    /// Realm-local credential, and any credential presented before then fails
    /// exactly as an invalid one would.
    ClaimRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmUserSummary {
    pub id: RealmUserId,
    /// Every Realm User names its owning Realm. There is no Realm User that
    /// spans Realms and no way to move one between them.
    pub realm_id: RealmId,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_identifier: Option<String>,
    pub status: RealmUserStatus,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// A Realm User login identifier. Unique within its Realm only — the same value
/// may identify a different User in another Realm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmUserIdentifierSummary {
    pub id: RealmUserIdentifierId,
    pub realm_id: RealmId,
    pub realm_user_id: RealmUserId,
    pub value: String,
    pub is_primary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmUserPasswordCredentialSummary {
    pub id: RealmUserCredentialId,
    pub realm_id: RealmId,
    pub realm_user_id: RealmUserId,
    pub status: PasswordCredentialStatus,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmUserSessionStatus {
    Active,
    Revoked,
    Expired,
}

/// A Realm User session, bound to one Realm and one User.
///
/// It is not a management session and its handle is not interchangeable with
/// one: the two planes use separate cookies, stores, and middleware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmUserSessionSummary {
    pub id: RealmUserSessionId,
    pub realm_id: RealmId,
    pub realm_user_id: RealmUserId,
    pub status: RealmUserSessionStatus,
    pub revision: i64,
    pub authenticated_at: String,
    pub last_activity_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmUserSecuritySummary {
    pub user: RealmUserSummary,
    pub identifiers: Vec<RealmUserIdentifierSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_credential: Option<RealmUserPasswordCredentialSummary>,
    pub active_session_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmUserDetail {
    pub security: RealmUserSecuritySummary,
    pub group_mappings: Vec<RealmGroupUserMappingSummary>,
    pub role_mappings: Vec<RealmUserRoleMappingSummary>,
    pub client_access: Vec<ClientAccessEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRealmUserRequest {
    pub identifier: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRealmUserRequest {
    pub expected_revision: i64,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmUserLifecycleRequest {
    pub expected_revision: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetRealmUserPasswordRequest {
    pub expected_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<SecretInput>,
    pub password: SecretInput,
}

impl std::fmt::Debug for SetRealmUserPasswordRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SetRealmUserPasswordRequest")
            .field("expected_revision", &self.expected_revision)
            .field("current_password", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Starts recovery for a Realm User, including a migrated `claim_required` one.
///
/// The response is the same whether or not the identifier exists in this Realm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRealmCredentialRecoveryRequest {
    pub identifier: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteRealmCredentialRecoveryRequest {
    pub token: SecretInput,
    pub password: SecretInput,
}

impl std::fmt::Debug for CompleteRealmCredentialRecoveryRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CompleteRealmCredentialRecoveryRequest")
            .field("token", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// A bounded Realm authentication failure.
///
/// Unknown identifier, wrong credential, disabled User, `claim_required` User,
/// a credential belonging to another Realm, and management credentials all
/// produce `InvalidCredentials`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmAuthenticationFailure {
    Throttled,
    InvalidCredentials,
}

// ---------------------------------------------------------------------------
// Realm Groups
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmGroupStatus {
    Active,
    Disabled,
}

/// A Realm-local application Group. Confers Client access and application roles
/// and never any Auth360 management permission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmGroupSummary {
    pub id: RealmGroupId,
    pub realm_id: RealmId,
    pub name: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub status: RealmGroupStatus,
    pub revision: i64,
    pub member_count: i64,
    /// The management administrator who created the Group, for attribution only.
    pub created_by_user_id: UserId,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmGroupUserMappingSummary {
    pub id: RealmGroupUserMappingId,
    pub realm_id: RealmId,
    pub realm_group_id: RealmGroupId,
    pub group_name: String,
    pub realm_user_id: RealmUserId,
    pub display_name: String,
    pub created_by_user_id: UserId,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmGroupDetail {
    pub group: RealmGroupSummary,
    pub members: Vec<RealmGroupUserMappingSummary>,
    pub role_mappings: Vec<RealmGroupRoleMappingSummary>,
    pub client_mappings: Vec<ClientGroupMappingSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRealmGroupRequest {
    pub name: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRealmGroupRequest {
    pub expected_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmGroupRevisionRequest {
    pub expected_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddRealmGroupUserMappingRequest {
    /// Must name a Realm User owned by this Group's Realm. A User from another
    /// Realm is rejected without disclosing that it exists.
    pub realm_user_id: RealmUserId,
    pub expected_group_revision: i64,
}

// ---------------------------------------------------------------------------
// Client access
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAccessStatus {
    Active,
    Revoked,
}

/// One way a Realm User reaches a Client.
///
/// A User holding both a direct mapping and Group-derived access appears once
/// per path, and each variant carries the identifier of the mapping that
/// actually confers it — revoking Group-derived access means editing the Group
/// mapping or the membership, never the User's direct mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientAccessPath {
    Direct {
        mapping_id: ClientUserMappingId,
    },
    Group {
        mapping_id: ClientGroupMappingId,
        realm_group_id: RealmGroupId,
        group_name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAccessEntry {
    pub realm_id: RealmId,
    pub client_id: ClientId,
    pub realm_user_id: RealmUserId,
    pub display_name: String,
    pub path: ClientAccessPath,
    pub status: ClientAccessStatus,
    pub revision: i64,
    pub created_at: String,
}

/// Direct Client access held by one Realm User.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientUserMappingSummary {
    pub id: ClientUserMappingId,
    pub realm_id: RealmId,
    pub client_id: ClientId,
    pub realm_user_id: RealmUserId,
    pub status: ClientAccessStatus,
    pub revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    pub created_by_user_id: UserId,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// Client access held by a Realm Group and inherited by its active members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientGroupMappingSummary {
    pub id: ClientGroupMappingId,
    pub realm_id: RealmId,
    pub client_id: ClientId,
    pub realm_group_id: RealmGroupId,
    pub group_name: String,
    pub status: ClientAccessStatus,
    pub revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    pub created_by_user_id: UserId,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClientUserMappingRequest {
    pub realm_user_id: RealmUserId,
    pub expected_user_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClientGroupMappingRequest {
    pub realm_group_id: RealmGroupId,
    pub expected_group_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeClientAccessRequest {
    pub expected_revision: i64,
}

// ---------------------------------------------------------------------------
// Application roles and permissions
// ---------------------------------------------------------------------------

/// A Realm-defined application permission code.
///
/// Realm roles may be composed only from application permissions, so this type
/// rejects anything that collides with the Auth360 management vocabulary. That
/// makes "a management permission was added to a Realm role" fail at the wire
/// boundary rather than depending on every handler remembering to check.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RealmPermissionCode(String);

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

const MAX_PERMISSION_CODE_LEN: usize = 128;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmPermissionSummary {
    pub realm_id: RealmId,
    pub code: RealmPermissionCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmRoleSummary {
    pub id: RealmRoleId,
    pub realm_id: RealmId,
    pub code: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub revision: i64,
    pub permissions: Vec<RealmPermissionCode>,
    pub created_by_user_id: UserId,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRealmRoleRequest {
    pub code: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub permissions: Vec<RealmPermissionCode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRealmRoleRequest {
    pub expected_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<RealmPermissionCode>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmUserRoleMappingSummary {
    pub id: RealmUserRoleMappingId,
    pub realm_id: RealmId,
    pub realm_user_id: RealmUserId,
    pub realm_role_id: RealmRoleId,
    pub role_code: String,
    pub revision: i64,
    pub created_by_user_id: UserId,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmGroupRoleMappingSummary {
    pub id: RealmGroupRoleMappingId,
    pub realm_id: RealmId,
    pub realm_group_id: RealmGroupId,
    pub group_name: String,
    pub realm_role_id: RealmRoleId,
    pub role_code: String,
    pub revision: i64,
    pub created_by_user_id: UserId,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapRealmUserRoleRequest {
    pub realm_role_id: RealmRoleId,
    pub expected_user_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapRealmGroupRoleRequest {
    pub realm_role_id: RealmRoleId,
    pub expected_group_revision: i64,
}

/// A role a Realm User holds through a Realm Group rather than directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDerivedRole {
    pub realm_group_id: RealmGroupId,
    pub group_name: String,
    pub realm_role_id: RealmRoleId,
    pub role_code: String,
}

/// A Realm User's resolved application authority.
///
/// Direct and Group-derived roles stay separate so the console can direct a
/// removal at the relationship that actually confers the role, while
/// `effective_permissions` is their union.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationAuthority {
    pub realm_id: RealmId,
    pub realm_user_id: RealmUserId,
    pub direct_roles: Vec<RealmUserRoleMappingSummary>,
    pub group_derived_roles: Vec<GroupDerivedRole>,
    pub effective_permissions: Vec<RealmPermissionCode>,
}

/// The claims an access token may carry.
///
/// Exhaustively bounded: Realm, subject, Client, audience, approved scope, and
/// resolved application roles and permissions. There is deliberately no field
/// for a Tenant, a Tenant mapping, a management User, or a management
/// permission, so management authority cannot become a token claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationClaims {
    pub realm_id: RealmId,
    pub subject: RealmUserId,
    pub client_id: ClientId,
    pub audience: Vec<String>,
    /// Exactly the scopes the User approved, never the scopes requested.
    pub scope: Vec<String>,
    pub roles: Vec<String>,
    pub permissions: Vec<RealmPermissionCode>,
}

#[cfg(test)]
mod tests {
    use super::{
        AddRealmGroupUserMappingRequest, ApplicationClaims, ClientAccessPath,
        CompleteRealmCredentialRecoveryRequest, RealmAuthenticationFailure, RealmPermissionCode,
        RealmPermissionCodeError, RealmUserStatus, SetRealmUserPasswordRequest,
    };
    use crate::ConsolePermission;
    use crate::SecretInput;
    use crate::ids::{RealmGroupId, RealmUserId};
    use serde_json::json;

    const UUID: &str = "0190f0c8b1d47c8fa1b2c3d4e5f60718";

    /// The contract-level half of "a Realm role rejects management
    /// permissions": every management code, in both spellings, is unusable as
    /// an application permission.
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

    /// Token claims are the place management authority would leak into the
    /// application plane, so the claim set must reject anything outside it.
    #[test]
    fn application_claims_cannot_carry_management_authority() {
        let claims: ApplicationClaims = serde_json::from_value(json!({
            "realm_id": format!("rlm_{UUID}"),
            "subject": format!("rusr_{UUID}"),
            "client_id": format!("cli_{UUID}"),
            "audience": ["https://api.example.com"],
            "scope": ["invoices.read"],
            "roles": ["billing_reader"],
            "permissions": ["invoices:read"]
        }))
        .expect("bounded application claims");
        assert_eq!(claims.scope, vec!["invoices.read".to_owned()]);

        for smuggled in [
            json!({"tenant_id": format!("tnt_{UUID}")}),
            json!({"management_permissions": ["realm:write"]}),
            json!({"user_id": format!("usr_{UUID}")}),
        ] {
            let mut payload = json!({
                "realm_id": format!("rlm_{UUID}"),
                "subject": format!("rusr_{UUID}"),
                "client_id": format!("cli_{UUID}"),
                "audience": [],
                "scope": [],
                "roles": [],
                "permissions": []
            });
            for (key, value) in smuggled.as_object().expect("object") {
                payload[key] = value.clone();
            }
            assert!(
                serde_json::from_value::<ApplicationClaims>(payload).is_err(),
                "{smuggled} must not be representable in application claims"
            );
        }

        // The subject is a Realm User; a management User cannot occupy the slot.
        assert!(
            serde_json::from_value::<ApplicationClaims>(json!({
                "realm_id": format!("rlm_{UUID}"),
                "subject": format!("usr_{UUID}"),
                "client_id": format!("cli_{UUID}"),
                "audience": [],
                "scope": [],
                "roles": [],
                "permissions": []
            }))
            .is_err()
        );

        // A management permission cannot appear even in the permissions list.
        assert!(
            serde_json::from_value::<ApplicationClaims>(json!({
                "realm_id": format!("rlm_{UUID}"),
                "subject": format!("rusr_{UUID}"),
                "client_id": format!("cli_{UUID}"),
                "audience": [],
                "scope": [],
                "roles": [],
                "permissions": ["realm:write"]
            }))
            .is_err()
        );
    }

    /// Access held through a Group is revoked by editing the Group mapping, so
    /// each path carries the identifier of the row that confers it — and those
    /// identifiers are distinct types.
    #[test]
    fn client_access_paths_name_the_mapping_that_confers_them() {
        let direct: ClientAccessPath = serde_json::from_value(json!({
            "kind": "direct",
            "mapping_id": format!("cum_{UUID}")
        }))
        .expect("direct path");
        assert!(matches!(direct, ClientAccessPath::Direct { .. }));

        let inherited: ClientAccessPath = serde_json::from_value(json!({
            "kind": "group",
            "mapping_id": format!("cgm_{UUID}"),
            "realm_group_id": format!("rgrp_{UUID}"),
            "group_name": "Billing"
        }))
        .expect("group path");
        match inherited {
            ClientAccessPath::Group {
                realm_group_id,
                group_name,
                ..
            } => {
                assert_eq!(
                    realm_group_id,
                    RealmGroupId::parse(format!("rgrp_{UUID}")).unwrap()
                );
                assert_eq!(group_name, "Billing");
            }
            ClientAccessPath::Direct { .. } => panic!("expected a Group path"),
        }

        // A direct-mapping identifier in a Group path would revoke the wrong
        // row, so the types must not interchange.
        assert!(
            serde_json::from_value::<ClientAccessPath>(json!({
                "kind": "group",
                "mapping_id": format!("cum_{UUID}"),
                "realm_group_id": format!("rgrp_{UUID}"),
                "group_name": "Billing"
            }))
            .is_err()
        );
    }

    #[test]
    fn realm_group_membership_requires_a_realm_user() {
        let add: AddRealmGroupUserMappingRequest = serde_json::from_value(json!({
            "realm_user_id": format!("rusr_{UUID}"),
            "expected_group_revision": 2
        }))
        .expect("membership add");
        assert_eq!(
            add.realm_user_id,
            RealmUserId::parse(format!("rusr_{UUID}")).unwrap()
        );

        // A management User must not be addable to an application Group.
        assert!(
            serde_json::from_value::<AddRealmGroupUserMappingRequest>(json!({
                "realm_user_id": format!("usr_{UUID}"),
                "expected_group_revision": 2
            }))
            .is_err()
        );
    }

    #[test]
    fn realm_credential_contracts_redact_secrets_and_bound_failures() {
        let recovery = CompleteRealmCredentialRecoveryRequest {
            token: SecretInput("sentinel-recovery-token".into()),
            password: SecretInput("sentinel-recovery-password".into()),
        };
        let password = SetRealmUserPasswordRequest {
            expected_revision: 1,
            current_password: Some(SecretInput("sentinel-current".into())),
            password: SecretInput("sentinel-next".into()),
        };
        for rendered in [format!("{recovery:?}"), format!("{password:?}")] {
            assert!(rendered.contains("REDACTED"), "{rendered}");
            assert!(!rendered.contains("sentinel-"), "{rendered}");
        }

        // A migrated subject's inability to log in must be indistinguishable
        // from a wrong password.
        assert_eq!(
            serde_json::to_string(&RealmAuthenticationFailure::InvalidCredentials).unwrap(),
            r#""invalid_credentials""#
        );
        assert!(
            serde_json::from_str::<RealmAuthenticationFailure>(r#""claim_required""#).is_err(),
            "recovery state must not be an authentication failure a caller can observe"
        );

        // It is, however, visible to an authorized administrator.
        assert_eq!(
            serde_json::to_string(&RealmUserStatus::ClaimRequired).unwrap(),
            r#""claim_required""#
        );
    }
}
