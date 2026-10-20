//! OAuth lifecycle, OIDC and discovery wire contracts.

use serde::{Deserialize, Serialize};

use super::secrets::SecretInput;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OAuthErrorResponse {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub error_description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub jwks_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub authorization_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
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
    #[schema(nullable = false)]
    pub revocation_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub introspection_endpoint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct JwkSet {
    pub keys: Vec<serde_json::Value>,
}

/// OpenID Provider discovery document. Served only once a realm satisfies OIDC readiness — an
/// active signing key, ID token issuance enabled, and UserInfo implemented — so every field here
/// is present, unlike `AuthorizationServerMetadata`'s optional fields for a realm still becoming
/// ready.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UserInfoResponse {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub email_verified: Option<bool>,
}

/// RFC 7009 revocation request. `token_type_hint` is advisory only; the endpoint locates the
/// token by trying it as a refresh token regardless.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct TokenIntrospectionResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub authz_model: Option<String>,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub aud: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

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
            authz_model: None,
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
            authz_model: Some("resource_scopes_v1".into()),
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
