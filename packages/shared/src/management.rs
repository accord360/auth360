//! Contracts for Auth360 management identities.
//!
//! A management User administers Tenants and Realms. It is global to an Auth360
//! deployment, holds its own identifiers, credentials, and sessions, and is
//! never an application subject of a Realm — a User who administers a Realm
//! still cannot log in to that Realm's applications. The Realm-plane
//! equivalents live in [`crate::realm`] and share no type with this module.

use serde::{Deserialize, Serialize};

use crate::ids::{UserCredentialId, UserId, UserIdentifierId, UserSessionId};
use crate::{PasswordCredentialStatus, SecretInput};

/// Global lifecycle of a management User.
///
/// Tenant participation has its own lifecycle on the Tenant User mapping, so a
/// User disabled here loses access to every Tenant while a revoked mapping
/// affects only one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSummary {
    pub id: UserId,
    pub display_name: String,
    /// Absent when no identifier is verified yet, and absent from listings the
    /// caller is not authorized to see identifiers in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_email: Option<String>,
    pub status: UserStatus,
    /// True while the User still holds a credential it must replace before
    /// ordinary administration — set for the bootstrap administrator and for
    /// any credential an administrator resets on the User's behalf.
    pub credential_rotation_required: bool,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserIdentifierSummary {
    pub id: UserIdentifierId,
    pub user_id: UserId,
    pub email: String,
    pub is_primary: bool,
    pub verified_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at: Option<String>,
}

/// A management password credential's metadata. The verifier is never exposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPasswordCredentialSummary {
    pub id: UserCredentialId,
    pub user_id: UserId,
    pub status: PasswordCredentialStatus,
    /// True while this credential is the one that must be rotated.
    pub rotation_required: bool,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserSessionStatus {
    Active,
    Revoked,
    Expired,
}

/// A management session. Carries no session verifier: the handle is returned
/// exactly once, at establishment, and thereafter lives only in an opaque
/// HttpOnly cookie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSessionSummary {
    pub id: UserSessionId,
    pub user_id: UserId,
    pub status: UserSessionStatus,
    pub revision: i64,
    pub authenticated_at: String,
    pub last_activity_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// Everything an administrator needs to judge one management User's security
/// state, with no credential or session material in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSecuritySummary {
    pub user: UserSummary,
    pub identifiers: Vec<UserIdentifierSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_credential: Option<UserPasswordCredentialSummary>,
    pub active_session_count: u32,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticateUserRequest {
    pub email: String,
    pub password: SecretInput,
}

impl std::fmt::Debug for AuthenticateUserRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticateUserRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// The result of a successful management login.
///
/// The CSRF token is bound to this session and is required by every
/// state-changing management request, so a cookie alone cannot mutate state.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSessionEstablished {
    pub user: UserSummary,
    pub session_handle: SecretInput,
    pub csrf_token: SecretInput,
    pub expires_at: String,
    /// True when the User may only rotate its credential until it does so.
    pub credential_rotation_required: bool,
}

impl std::fmt::Debug for UserSessionEstablished {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UserSessionEstablished")
            .field("user", &self.user)
            .field("session_handle", &"[REDACTED]")
            .field("csrf_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field(
                "credential_rotation_required",
                &self.credential_rotation_required,
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveUserSessionRequest {
    pub session_handle: SecretInput,
}

impl std::fmt::Debug for ResolveUserSessionRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResolveUserSessionRequest")
            .field("session_handle", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeUserSessionRequest {
    pub session_handle: SecretInput,
    pub csrf_token: SecretInput,
}

impl std::fmt::Debug for RevokeUserSessionRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RevokeUserSessionRequest")
            .field("session_handle", &"[REDACTED]")
            .field("csrf_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserRequest {
    pub email: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    pub expected_revision: i64,
    pub display_name: String,
}

/// Replaces a management password credential.
///
/// A User rotating its own credential proves possession of the current one; an
/// administrator resetting another User's credential does not, and the result
/// is a rotation-required credential rather than a usable one.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetUserPasswordRequest {
    pub expected_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<SecretInput>,
    pub password: SecretInput,
}

impl std::fmt::Debug for SetUserPasswordRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SetUserPasswordRequest")
            .field("expected_revision", &self.expected_revision)
            .field("current_password", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserLifecycleRequest {
    pub expected_revision: i64,
}

/// A bounded management authentication failure.
///
/// Every rejected login — unknown identifier, wrong credential, disabled User,
/// unverified identifier, or throttled attempt — returns this same shape, so a
/// caller cannot learn whether an email belongs to a management User.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementAuthenticationFailure {
    /// The only publicly distinguishable outcome, and only because a client
    /// must be able to back off rather than retry immediately.
    Throttled,
    InvalidCredentials,
}

#[cfg(test)]
mod tests {
    use super::{
        AuthenticateUserRequest, ManagementAuthenticationFailure, ResolveUserSessionRequest,
        RevokeUserSessionRequest, SetUserPasswordRequest, UserSessionEstablished, UserStatus,
        UserSummary,
    };
    use crate::SecretInput;
    use crate::ids::UserId;
    use serde_json::json;

    fn user() -> UserSummary {
        UserSummary {
            id: UserId::parse("usr_0190f0c8b1d47c8fa1b2c3d4e5f60718").expect("user id"),
            display_name: "Ada".into(),
            primary_email: Some("ada@example.com".into()),
            status: UserStatus::Active,
            credential_rotation_required: false,
            revision: 1,
            created_at: "2026-08-17T00:00:00Z".into(),
            updated_at: "2026-08-17T00:00:00Z".into(),
        }
    }

    /// Every management contract that carries a secret must keep it out of
    /// `Debug`, because these values reach `tracing` fields and error contexts.
    #[test]
    fn management_contract_secrets_are_redacted_in_debug_output() {
        let login = AuthenticateUserRequest {
            email: "ada@example.com".into(),
            password: SecretInput("sentinel-management-password".into()),
        };
        let established = UserSessionEstablished {
            user: user(),
            session_handle: SecretInput("sentinel-management-session".into()),
            csrf_token: SecretInput("sentinel-management-csrf".into()),
            expires_at: "2026-08-18T00:00:00Z".into(),
            credential_rotation_required: true,
        };
        let resolve = ResolveUserSessionRequest {
            session_handle: SecretInput("sentinel-resolve-handle".into()),
        };
        let revoke = RevokeUserSessionRequest {
            session_handle: SecretInput("sentinel-revoke-handle".into()),
            csrf_token: SecretInput("sentinel-revoke-csrf".into()),
        };
        let password = SetUserPasswordRequest {
            expected_revision: 4,
            current_password: Some(SecretInput("sentinel-current-password".into())),
            password: SecretInput("sentinel-next-password".into()),
        };

        for rendered in [
            format!("{login:?}"),
            format!("{established:?}"),
            format!("{resolve:?}"),
            format!("{revoke:?}"),
            format!("{password:?}"),
        ] {
            assert!(rendered.contains("REDACTED"), "{rendered}");
            assert!(!rendered.contains("sentinel-"), "{rendered}");
        }

        // Non-secret context stays visible: a redacted Debug that hides the
        // subject would make authentication failures undiagnosable.
        assert!(format!("{login:?}").contains("ada@example.com"));
        assert!(format!("{established:?}").contains("credential_rotation_required: true"));
    }

    /// A management session handle must not be mistakable for a Realm session
    /// handle, so the User it establishes is typed to the management plane.
    #[test]
    fn management_contracts_only_accept_management_identifiers() {
        assert!(
            serde_json::from_value::<UserSummary>(json!({
                "id": "rusr_0190f0c8b1d47c8fa1b2c3d4e5f60718",
                "display_name": "Ada",
                "status": "active",
                "credential_rotation_required": false,
                "revision": 1,
                "created_at": "now",
                "updated_at": "now"
            }))
            .is_err(),
            "a Realm User identifier must not deserialize as a management User"
        );

        let summary: UserSummary = serde_json::from_value(json!({
            "id": "usr_0190f0c8b1d47c8fa1b2c3d4e5f60718",
            "display_name": "Ada",
            "status": "active",
            "credential_rotation_required": false,
            "revision": 1,
            "created_at": "now",
            "updated_at": "now"
        }))
        .expect("a management identifier is accepted");
        assert!(summary.primary_email.is_none());
        assert_eq!(summary.status, UserStatus::Active);
    }

    #[test]
    fn management_requests_reject_unknown_fields() {
        // A caller must not be able to smuggle authority into a login or a
        // credential change by adding a field the server silently ignores.
        assert!(
            serde_json::from_value::<AuthenticateUserRequest>(json!({
                "email": "ada@example.com",
                "password": "safe-value",
                "tenant_id": "tnt_foreign"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<SetUserPasswordRequest>(json!({
                "expected_revision": 1,
                "password": "safe-value",
                "credential_rotation_required": false
            }))
            .is_err()
        );

        // Self-service rotation omits nothing; an administrator reset omits the
        // current password, which must remain optional rather than empty.
        let reset: SetUserPasswordRequest = serde_json::from_value(json!({
            "expected_revision": 2,
            "password": "safe-value"
        }))
        .expect("administrator reset");
        assert!(reset.current_password.is_none());
    }

    #[test]
    fn authentication_failures_stay_bounded() {
        assert_eq!(
            serde_json::to_string(&ManagementAuthenticationFailure::InvalidCredentials).unwrap(),
            r#""invalid_credentials""#
        );
        // No variant may distinguish an unknown identifier from a wrong
        // password, so nothing resembling one deserializes.
        assert!(
            serde_json::from_str::<ManagementAuthenticationFailure>(r#""unknown_user""#).is_err()
        );
        assert!(
            serde_json::from_str::<ManagementAuthenticationFailure>(r#""user_disabled""#).is_err()
        );
    }

    #[test]
    fn session_and_user_status_wire_values_are_stable() {
        use super::UserSessionStatus;

        assert_eq!(
            serde_json::to_string(&UserStatus::Disabled).unwrap(),
            r#""disabled""#
        );
        assert_eq!(
            serde_json::to_string(&UserSessionStatus::Revoked).unwrap(),
            r#""revoked""#
        );
        // `claim_required` belongs to migrated Realm Users, never to a
        // management User, so it must not be representable here.
        assert!(serde_json::from_str::<UserStatus>(r#""claim_required""#).is_err());
    }
}
