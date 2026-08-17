//! Contracts for the Realm OAuth authorization-code flow and its hosted
//! login and consent interactions.
//!
//! Every request here resolves inside exactly one Realm and authenticates only
//! that Realm's Users. The browser never holds authorization state: it carries
//! an opaque [`InteractionHandle`], and the Realm, Client, redirect URI, PKCE
//! challenge, requested scopes, state, and expiry stay in server-controlled
//! storage so a substituted redirect URI or Client cannot continue a flow.
//!
//! S256 PKCE is mandatory. There is no `plain` challenge method and no way to
//! express one.

use serde::{Deserialize, Serialize};

use crate::SecretInput;
use crate::ids::{ClientId, RealmGroupId, RealmId, RealmUserId};

// ---------------------------------------------------------------------------
// Authorization request
// ---------------------------------------------------------------------------

/// The only response type Auth360 implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseType {
    Code,
}

/// The only PKCE challenge method Auth360 accepts.
///
/// `plain` is deliberately not representable: a downgrade cannot be requested,
/// so it cannot be mistakenly honoured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CodeChallengeMethod {
    S256,
}

/// A public authorization request, as received on the query string.
///
/// `redirect_uri` is recorded here only so it can be compared for exact
/// equality against a registered URI. It is never echoed back to a caller and
/// never used as a redirect target before that comparison succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub response_type: ResponseType,
    pub client_id: ClientId,
    pub redirect_uri: String,
    /// Space-delimited, exactly as the Client sent it.
    pub scope: String,
    pub state: String,
    pub code_challenge: String,
    pub code_challenge_method: CodeChallengeMethod,
}

/// An opaque reference to a server-side authorization interaction.
///
/// This is the *only* authorization state the browser holds. It is a bearer
/// capability for continuing one interaction, so it is redacted in `Debug` and
/// is safe to place in SSR and hydration payloads only because it reveals
/// nothing about the Realm User, Client, or scopes on its own.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InteractionHandle(pub String);

impl std::fmt::Debug for InteractionHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InteractionHandle([REDACTED])")
    }
}

impl InteractionHandle {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Hosted login
// ---------------------------------------------------------------------------

/// Display-safe data for the hosted login page.
///
/// Contains no Realm User data at all — the page is rendered before anyone is
/// authenticated — and no requested-scope detail, which belongs to consent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedLoginView {
    pub interaction: InteractionHandle,
    pub realm_name: String,
    pub client_name: String,
    /// Present after a failed attempt. Bounded so a retry cannot enumerate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<HostedLoginFailure>,
}

/// Why a hosted login attempt was refused.
///
/// `InvalidCredentials` covers an unknown identifier, a wrong password, a
/// disabled or `claim_required` Realm User, a credential from another Realm,
/// and management credentials presented to an application login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostedLoginFailure {
    InvalidCredentials,
    Throttled,
    /// The interaction expired or was already consumed. The User must restart
    /// from the Client rather than be redirected onward from here.
    InteractionUnavailable,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitHostedLoginRequest {
    /// The interaction being continued. Everything else about the flow is read
    /// from server-side state keyed by this handle, so the browser cannot
    /// replace the Client, redirect URI, or scopes.
    pub interaction: InteractionHandle,
    pub identifier: String,
    pub password: SecretInput,
}

impl std::fmt::Debug for SubmitHostedLoginRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SubmitHostedLoginRequest")
            .field("interaction", &self.interaction)
            .field("identifier", &self.identifier)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Consent
// ---------------------------------------------------------------------------

/// One scope as shown to a Realm User, with no internal identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentScopeView {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Display-safe data for the hosted consent page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedConsentView {
    pub interaction: InteractionHandle,
    pub realm_name: String,
    pub client_name: String,
    /// Exactly the scopes the decision will apply to.
    pub scopes: Vec<ConsentScopeView>,
    /// Shown so the User knows which identity is granting access.
    pub subject_display_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentDecision {
    Approve,
    Deny,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitConsentDecisionRequest {
    pub interaction: InteractionHandle,
    /// A decision applies to the whole bound scope set. Per-scope selection is
    /// not offered, so a browser cannot approve a scope that was never shown.
    pub decision: ConsentDecision,
}

impl std::fmt::Debug for SubmitConsentDecisionRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SubmitConsentDecisionRequest")
            .field("interaction", &self.interaction)
            .field("decision", &self.decision)
            .finish()
    }
}

/// A recorded consent decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentDecisionSummary {
    pub realm_id: RealmId,
    pub client_id: ClientId,
    pub realm_user_id: RealmUserId,
    pub decision: ConsentDecision,
    pub scopes: Vec<String>,
    pub decided_at: String,
}

/// Where to send the browser next.
///
/// Always a URI the server constructed from a registered redirect URI or its own
/// hosted routes — never a value taken from the current request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionContinuation {
    pub redirect_uri: String,
}

// ---------------------------------------------------------------------------
// Token endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantType {
    AuthorizationCode,
    RefreshToken,
}

/// A token request.
///
/// One shape serves both grants; the server validates that the fields required
/// by the presented `grant_type` are present and ignores nothing silently.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRequest {
    pub grant_type: GrantType,
    pub client_id: ClientId,
    /// Present only for a confidential Client using `client_secret_post`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<SecretInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<SecretInput>,
    /// Must equal the redirect URI bound to the code, exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_verifier: Option<SecretInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<SecretInput>,
}

impl std::fmt::Debug for TokenRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TokenRequest")
            .field("grant_type", &self.grant_type)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("code_verifier", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .finish()
    }
}

/// Issued token material.
///
/// The refresh token is opaque and rotated on every use; presenting a consumed
/// one revokes its whole family.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: SecretInput,
    pub token_type: String,
    pub expires_in: u32,
    pub refresh_token: SecretInput,
    /// Exactly the approved scopes, which may be narrower than those requested.
    pub scope: String,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &"[REDACTED]")
            .field("scope", &self.scope)
            .finish()
    }
}

/// Evidence that token material was issued.
///
/// Carries no token, code, or verifier — only what an administrator needs to
/// investigate an issuance after the fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedTokenEvidence {
    pub realm_id: RealmId,
    pub client_id: ClientId,
    pub realm_user_id: RealmUserId,
    pub scopes: Vec<String>,
    pub issued_at: String,
    pub access_token_expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_family_rotated_from: Option<String>,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Standard OAuth error codes Auth360 returns.
///
/// The set is closed: an internal failure surfaces as `ServerError` rather than
/// as a code that describes Auth360's internals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthErrorCode {
    InvalidRequest,
    UnauthorizedClient,
    AccessDenied,
    UnsupportedResponseType,
    InvalidScope,
    ServerError,
    TemporarilyUnavailable,
    InvalidClient,
    InvalidGrant,
    UnsupportedGrantType,
}

/// A bounded OAuth error.
///
/// `error_description` is only ever set from a fixed set of server-authored
/// strings. It never contains a redirect URI, identifier, scope value, SQL
/// state, or any other caller-supplied or internal detail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthErrorResponse {
    pub error: OAuthErrorCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    /// Echoed back only when the request's `state` was bound to a validated
    /// interaction, so an unvalidated value is never reflected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// A Realm Group whose membership conferred access during authorization.
///
/// Recorded on the interaction so an audit reader can see why a Client was
/// reachable without re-resolving membership that may since have changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizingRealmGroup {
    pub realm_group_id: RealmGroupId,
    pub group_name: String,
}

#[cfg(test)]
mod tests {
    use super::{
        AuthorizationRequest, CodeChallengeMethod, ConsentDecision, GrantType, HostedConsentView,
        HostedLoginView, InteractionHandle, OAuthErrorCode, OAuthErrorResponse,
        SubmitConsentDecisionRequest, SubmitHostedLoginRequest, TokenRequest, TokenResponse,
    };
    use crate::SecretInput;
    use serde_json::json;

    const UUID: &str = "0190f0c8b1d47c8fa1b2c3d4e5f60718";

    fn authorization_request_json() -> serde_json::Value {
        json!({
            "response_type": "code",
            "client_id": format!("cli_{UUID}"),
            "redirect_uri": "https://app.example.com/callback",
            "scope": "invoices.read",
            "state": "opaque-client-state",
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "code_challenge_method": "S256"
        })
    }

    /// PKCE downgrade is the classic authorization-code attack, so `plain` must
    /// be unrepresentable rather than merely rejected somewhere downstream.
    #[test]
    fn only_s256_pkce_and_the_code_response_type_are_representable() {
        let request: AuthorizationRequest =
            serde_json::from_value(authorization_request_json()).expect("valid request");
        assert_eq!(request.code_challenge_method, CodeChallengeMethod::S256);

        for downgrade in ["plain", "s256", "PLAIN", "none"] {
            let mut payload = authorization_request_json();
            payload["code_challenge_method"] = json!(downgrade);
            assert!(
                serde_json::from_value::<AuthorizationRequest>(payload).is_err(),
                "`{downgrade}` must not be an accepted challenge method"
            );
        }

        // Implicit and hybrid flows are not implemented and cannot be asked for.
        for response_type in ["token", "id_token", "code token", "none"] {
            let mut payload = authorization_request_json();
            payload["response_type"] = json!(response_type);
            assert!(
                serde_json::from_value::<AuthorizationRequest>(payload).is_err(),
                "`{response_type}` must not be an accepted response type"
            );
        }

        // The Client is typed, so a Realm User or Tenant identifier cannot
        // occupy the `client_id` slot.
        let mut payload = authorization_request_json();
        payload["client_id"] = json!(format!("rusr_{UUID}"));
        assert!(serde_json::from_value::<AuthorizationRequest>(payload).is_err());
    }

    /// The handle is a bearer capability: it may appear in hydration state, but
    /// it must never reach a log through `Debug`.
    #[test]
    fn interaction_handles_are_redacted_but_still_serialize() {
        let handle = InteractionHandle("aix-opaque-continuation-secret".into());
        assert!(!format!("{handle:?}").contains("opaque-continuation-secret"));
        assert!(format!("{handle:?}").contains("REDACTED"));
        assert_eq!(
            serde_json::to_string(&handle).unwrap(),
            r#""aix-opaque-continuation-secret""#
        );
    }

    /// Continuing an interaction must depend on nothing the browser can change,
    /// so the submission carries a handle and credentials and no flow state.
    #[test]
    fn hosted_login_submission_cannot_carry_replacement_flow_state() {
        let submission = SubmitHostedLoginRequest {
            interaction: InteractionHandle("aix-handle".into()),
            identifier: "ada@example.com".into(),
            password: SecretInput("sentinel-realm-password".into()),
        };
        let rendered = format!("{submission:?}");
        assert!(rendered.contains("REDACTED"));
        assert!(!rendered.contains("sentinel-realm-password"));
        assert!(rendered.contains("ada@example.com"));

        for smuggled in ["redirect_uri", "client_id", "scope", "state", "realm_id"] {
            let mut payload = json!({
                "interaction": "aix-handle",
                "identifier": "ada@example.com",
                "password": "safe-value"
            });
            payload[smuggled] = json!("https://attacker.example.com/callback");
            assert!(
                serde_json::from_value::<SubmitHostedLoginRequest>(payload).is_err(),
                "a browser must not be able to supply `{smuggled}`"
            );
        }
    }

    /// A consent decision applies to the bound scope set as a whole; a browser
    /// must not be able to name the scopes it is approving.
    #[test]
    fn consent_decisions_apply_to_the_bound_scope_set() {
        let approve: SubmitConsentDecisionRequest = serde_json::from_value(json!({
            "interaction": "aix-handle",
            "decision": "approve"
        }))
        .expect("approval");
        assert_eq!(approve.decision, ConsentDecision::Approve);

        assert!(
            serde_json::from_value::<SubmitConsentDecisionRequest>(json!({
                "interaction": "aix-handle",
                "decision": "approve",
                "scopes": ["invoices.write"]
            }))
            .is_err(),
            "a browser must not choose which scopes it approves"
        );
        assert!(
            serde_json::from_value::<SubmitConsentDecisionRequest>(json!({
                "interaction": "aix-handle",
                "decision": "partial"
            }))
            .is_err()
        );
    }

    /// The hosted pages are server-rendered and hydrated, so their payloads are
    /// exactly the place a secret would leak into the DOM.
    #[test]
    fn hosted_views_carry_only_display_safe_data() {
        let login: HostedLoginView = serde_json::from_value(json!({
            "interaction": "aix-handle",
            "realm_name": "Acme",
            "client_name": "Acme Billing",
            "failure": "invalid_credentials"
        }))
        .expect("login view");
        // No Realm User exists yet at login, and none may be implied.
        let rendered = serde_json::to_value(&login).expect("serialize");
        for leaked in ["realm_user_id", "subject", "password", "csrf_token"] {
            assert!(rendered.get(leaked).is_none(), "{leaked} must not appear");
        }

        let consent: HostedConsentView = serde_json::from_value(json!({
            "interaction": "aix-handle",
            "realm_name": "Acme",
            "client_name": "Acme Billing",
            "scopes": [{"name": "invoices.read", "description": "Read invoices"}],
            "subject_display_name": "Ada"
        }))
        .expect("consent view");
        assert_eq!(consent.scopes.len(), 1);
        let rendered = serde_json::to_value(&consent).expect("serialize");
        for leaked in ["realm_user_id", "session_handle", "code", "access_token"] {
            assert!(rendered.get(leaked).is_none(), "{leaked} must not appear");
        }
    }

    #[test]
    fn token_contracts_redact_every_secret() {
        let request = TokenRequest {
            grant_type: GrantType::AuthorizationCode,
            client_id: crate::ids::ClientId::parse(format!("cli_{UUID}")).expect("client"),
            client_secret: Some(SecretInput("sentinel-client-secret".into())),
            code: Some(SecretInput("sentinel-authorization-code".into())),
            redirect_uri: Some("https://app.example.com/callback".into()),
            code_verifier: Some(SecretInput("sentinel-code-verifier".into())),
            refresh_token: None,
        };
        let response = TokenResponse {
            access_token: SecretInput("sentinel-access-token".into()),
            token_type: "Bearer".into(),
            expires_in: 600,
            refresh_token: SecretInput("sentinel-refresh-token".into()),
            scope: "invoices.read".into(),
        };

        for rendered in [format!("{request:?}"), format!("{response:?}")] {
            assert!(rendered.contains("REDACTED"), "{rendered}");
            assert!(!rendered.contains("sentinel-"), "{rendered}");
        }

        // Non-secret operational detail stays legible.
        assert!(format!("{request:?}").contains("AuthorizationCode"));
        assert!(format!("{response:?}").contains("600"));
        assert!(format!("{response:?}").contains("invoices.read"));
    }

    #[test]
    fn oauth_errors_stay_within_the_standard_closed_set() {
        let denial = OAuthErrorResponse {
            error: OAuthErrorCode::AccessDenied,
            error_description: Some("The request was denied.".into()),
            state: Some("opaque-client-state".into()),
        };
        assert_eq!(
            serde_json::to_value(&denial).expect("serialize")["error"],
            "access_denied"
        );

        // An error must not be able to describe Auth360's internals.
        for invented in ["database_error", "realm_disabled", "user_not_found"] {
            assert!(
                serde_json::from_str::<OAuthErrorCode>(&format!("\"{invented}\"")).is_err(),
                "`{invented}` must not be an OAuth error code"
            );
        }

        // A response with no bound state omits it rather than echoing one.
        let bare = OAuthErrorResponse {
            error: OAuthErrorCode::InvalidRequest,
            error_description: None,
            state: None,
        };
        let value = serde_json::to_value(&bare).expect("serialize");
        assert!(value.get("state").is_none());
        assert!(value.get("error_description").is_none());
    }
}
