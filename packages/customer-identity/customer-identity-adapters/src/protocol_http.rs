//! Protocol transport decoding with fixed errors and no cached credential responses.
use crate::{
    business_http::{BusinessState, no_store},
    transport::{ApiError, SafePath as Path},
};
use axum::{
    Form, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use customer_identity_application::protocol::{MachineGrant, MachineTokenIssuer, ProtocolError};
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Form-encoded token request. Unsupported grants fail explicitly.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenForm {
    /// OAuth grant type.
    pub grant_type: String,
    /// Public client identifier, or exact match for authenticated confidential clients.
    pub client_id: Option<Uuid>,
    /// One-use authorization code.
    pub code: Option<String>,
    /// Exact original authorization redirect.
    pub redirect_uri: Option<String>,
    /// Original S256 verifier.
    pub code_verifier: Option<String>,
    /// Rotating opaque refresh credential.
    pub refresh_token: Option<String>,
    /// Explicit requested qualified API scopes.
    pub scope: Option<String>,
}
/// One-time credential output, deliberately not Debug.
#[derive(Serialize, ToSchema)]
pub struct TokenResponse {
    /// Provider authorization selector returned only for a consented broker grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_authorization_id: Option<Uuid>,
    /// Signed access credential.
    pub access_token: String,
    /// OIDC identity credential when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    /// Rotating refresh credential when enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Bearer or DPoP, according to validated binding.
    pub token_type: &'static str,
    /// Lifetime in seconds.
    pub expires_in: u32,
    /// Exact approved scope values.
    pub scope: String,
}
/// Fixed OAuth errors; confidential authentication failures include the Basic challenge.
fn protocol_error(error: ProtocolError) -> Response {
    let (status, code) = match error {
        ProtocolError::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid_request"),
        ProtocolError::InvalidClient => (StatusCode::UNAUTHORIZED, "invalid_client"),
        ProtocolError::InvalidGrant => (StatusCode::BAD_REQUEST, "invalid_grant"),
        ProtocolError::DurationUnavailable => (
            StatusCode::BAD_REQUEST,
            "authorization_duration_unavailable",
        ),
        ProtocolError::InvalidScope => (StatusCode::BAD_REQUEST, "invalid_scope"),
        ProtocolError::InvalidProof => (StatusCode::BAD_REQUEST, "invalid_dpop_proof"),
        ProtocolError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    };
    let mut response = ApiError(status, code).into_response();
    if error == ProtocolError::InvalidClient {
        response.headers_mut().insert(
            "www-authenticate",
            "Basic realm=\"customer-token\"".parse().unwrap(),
        );
    }
    response
}
/// Decodes exactly one Basic credential pair, including OAuth form component escaping.
pub(crate) fn basic(headers: &HeaderMap) -> Result<(IdentityId, SessionToken), ProtocolError> {
    let invalid = ProtocolError::InvalidClient;
    if headers.get_all("authorization").iter().count() != 1 {
        return Err(invalid);
    }
    let value = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(invalid)?;
    let (scheme, encoded) = value.split_once(' ').ok_or(invalid)?;
    if !scheme.eq_ignore_ascii_case("basic") || encoded.len() > 2048 {
        return Err(invalid);
    }
    let bytes = STANDARD.decode(encoded).map_err(|_| invalid)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid)?;
    let (client, secret) = text.split_once(':').ok_or(invalid)?;
    let decode = |value: &str| -> Result<String, ProtocolError> {
        if value.contains('&') || value.contains('=') {
            return Err(invalid);
        }
        let encoded = format!("value={value}");
        let mut pairs = url::form_urlencoded::parse(encoded.as_bytes());
        let (_, decoded) = pairs.next().ok_or(invalid)?;
        Ok(decoded.into_owned())
    };
    let client = Uuid::parse_str(&decode(client)?).map_err(|_| invalid)?;
    let secret = SessionToken::new(decode(secret)?).map_err(|_| invalid)?;
    Ok((IdentityId::from_uuid(client), secret))
}
/// Exchanges a supported grant only after current client and proof checks.
#[utoipa::path(post,operation_id="protocol_token",path="/directories/{identity_directory_id}/oauth/token",params(("identity_directory_id"=Uuid,Path)),request_body(content=TokenForm,content_type="application/x-www-form-urlencoded"),responses((status=200,description="Issued token",body=TokenResponse),(status=400,description="Invalid grant, scope or proof",body=crate::transport::ErrorBody),(status=401,description="Invalid client",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn token(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    form: Result<Form<TokenForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let result = async {
        let Form(form) = form.map_err(|_| ProtocolError::InvalidRequest)?;
        let (client, secret) = if headers.contains_key("authorization") {
            let (client, secret) = basic(&headers)?;
            if form.client_id.is_some_and(|id| id != *client.as_uuid()) {
                return Err(ProtocolError::InvalidClient);
            }
            (client, Some(secret))
        } else {
            (
                IdentityId::from_uuid(form.client_id.ok_or(ProtocolError::InvalidClient)?),
                None,
            )
        };
        if headers.get_all("dpop").iter().count() > 1 {
            return Err(ProtocolError::InvalidProof);
        }
        let dpop = headers
            .get("dpop")
            .map(|v| v.to_str().map_err(|_| ProtocolError::InvalidProof))
            .transpose()?;
        let store = state.signing.as_ref().ok_or(ProtocolError::Unavailable)?;
        match form.grant_type.as_str() {
            "client_credentials" => {
                if form.refresh_token.is_some()
                    || form.code.is_some()
                    || form.redirect_uri.is_some()
                    || form.code_verifier.is_some()
                {
                    return Err(ProtocolError::InvalidRequest);
                }
                store
                    .issue_machine(MachineGrant {
                        directory: IdentityDirectoryId::from_uuid(directory),
                        client,
                        secret: secret.as_ref().ok_or(ProtocolError::InvalidClient)?,
                        scope: form.scope.as_deref().unwrap_or(""),
                        dpop,
                    })
                    .await
            }
            "authorization_code" => {
                use customer_identity_application::protocol::{CodeExchange, CodeTokenIssuer};
                if form.scope.is_some() || form.refresh_token.is_some() {
                    return Err(ProtocolError::InvalidRequest);
                }
                store
                    .exchange_code(CodeExchange {
                        directory: IdentityDirectoryId::from_uuid(directory),
                        client,
                        secret: secret.as_ref(),
                        code: form.code.as_deref().ok_or(ProtocolError::InvalidRequest)?,
                        redirect_uri: form
                            .redirect_uri
                            .as_deref()
                            .ok_or(ProtocolError::InvalidRequest)?,
                        verifier: form
                            .code_verifier
                            .as_deref()
                            .ok_or(ProtocolError::InvalidRequest)?,
                        dpop,
                    })
                    .await
            }
            "refresh_token" => {
                use customer_identity_application::protocol::{
                    RefreshExchange, RefreshTokenIssuer,
                };
                if form.code.is_some()
                    || form.redirect_uri.is_some()
                    || form.code_verifier.is_some()
                {
                    return Err(ProtocolError::InvalidRequest);
                }
                store
                    .exchange_refresh(RefreshExchange {
                        directory: IdentityDirectoryId::from_uuid(directory),
                        client,
                        secret: secret.as_ref(),
                        refresh_token: form
                            .refresh_token
                            .as_deref()
                            .ok_or(ProtocolError::InvalidRequest)?,
                        scope: form.scope.as_deref(),
                        dpop,
                    })
                    .await
            }
            _ => Err(ProtocolError::InvalidRequest),
        }
    }
    .await;
    match result {
        Ok(token) => no_store(TokenResponse {
            provider_authorization_id: token.provider_authorization_id.map(|id| *id.as_uuid()),
            access_token: token.access_token,
            id_token: token.id_token,
            refresh_token: token.refresh_token,
            token_type: if token.proof_bound { "DPoP" } else { "Bearer" },
            expires_in: token.expires_in,
            scope: token.scope,
        }),
        Err(error) => protocol_error(error),
    }
}
/// Adds supported protocol operations to the bounded business router.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/directories/{identity_directory_id}/oidc/logout",
            post(logout),
        )
        .route(
            "/directories/{identity_directory_id}/oidc/userinfo",
            axum::routing::get(userinfo),
        )
        .route(
            "/directories/{identity_directory_id}/oauth/introspect",
            post(introspect),
        )
        .route(
            "/directories/{identity_directory_id}/oauth/revoke",
            post(revoke),
        )
        .route(
            "/directories/{identity_directory_id}/.well-known/openid-configuration",
            axum::routing::get(discovery),
        )
        .route(
            "/directories/{identity_directory_id}/oauth/token",
            post(token),
        )
}

/// Discovery advertises only fully implemented, currently usable grant capabilities.
#[derive(Serialize, ToSchema)]
pub struct Discovery {
    /// Immutable directory issuer.
    pub issuer: String,
    /// Public verification material, including unexpired key overlap.
    pub jwks_uri: String,
    /// Present only when a supported grant is currently issuable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    /// Hosted authorization endpoint when interactive routing is configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    /// Online OIDC claims endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,
    /// RP logout endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,
    /// Online owning-client token validation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub introspection_endpoint: Option<String>,
    /// Possession-bound token revocation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    /// Stable directory-local subjects.
    pub subject_types_supported: Vec<&'static str>,
    /// Actual supported identity-token algorithm.
    pub id_token_signing_alg_values_supported: Vec<&'static str>,
    /// Mandatory PKCE algorithm.
    pub code_challenge_methods_supported: Vec<&'static str>,

    /// Actual currently issuable grant types.
    pub grant_types_supported: Vec<&'static str>,
    /// Interactive response types remain empty until browser workflows are available.
    pub response_types_supported: Vec<&'static str>,
    /// Supported authenticated token endpoint method.
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    /// Proof algorithm; never inferred from attacker headers.
    pub dpop_signing_alg_values_supported: Vec<&'static str>,
}
/// Returns truthful capability metadata without requiring a hosted UI for machines.
#[utoipa::path(get,operation_id="protocol_discovery",path="/directories/{identity_directory_id}/.well-known/openid-configuration",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Current protocol capabilities",body=Discovery),(status=404,description="Unavailable directory",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn discovery(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
) -> Result<Response, ApiError> {
    use customer_identity_application::protocol::ProtocolReadinessReader;
    let store = state.signing.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "signing_unavailable",
    ))?;
    let readiness = store
        .protocol_readiness(IdentityDirectoryId::from_uuid(directory))
        .await
        .map_err(|error| match error {
            ProtocolError::InvalidRequest => ApiError(StatusCode::NOT_FOUND, "not_found"),
            _ => ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        })?;
    let ready = readiness.machine || readiness.interactive;
    let mut grants = Vec::new();
    if readiness.machine {
        grants.push("client_credentials");
    }
    if readiness.interactive {
        grants.push("authorization_code");
    }
    if readiness.refresh {
        grants.push("refresh_token");
    }
    let mut authentication = Vec::new();
    if readiness.confidential_client {
        authentication.push("client_secret_basic");
    }
    if readiness.public_client {
        authentication.push("none");
    }
    Ok(no_store(Discovery {
        jwks_uri: format!("{}/jwks", readiness.issuer),
        token_endpoint: ready.then(|| format!("{}/oauth/token", readiness.issuer)),
        authorization_endpoint: readiness
            .interactive
            .then(|| format!("{}/oauth/authorize", readiness.issuer)),
        userinfo_endpoint: readiness
            .oidc
            .then(|| format!("{}/oidc/userinfo", readiness.issuer)),
        end_session_endpoint: readiness
            .oidc
            .then(|| format!("{}/oidc/logout", readiness.issuer)),
        introspection_endpoint: readiness
            .confidential_client
            .then(|| format!("{}/oauth/introspect", readiness.issuer)),
        revocation_endpoint: ready.then(|| format!("{}/oauth/revoke", readiness.issuer)),
        issuer: readiness.issuer,
        grant_types_supported: grants,
        response_types_supported: if readiness.interactive {
            vec!["code"]
        } else {
            vec![]
        },
        token_endpoint_auth_methods_supported: authentication,
        dpop_signing_alg_values_supported: if ready { vec!["ES256"] } else { vec![] },
        subject_types_supported: if readiness.oidc {
            vec!["public"]
        } else {
            vec![]
        },
        id_token_signing_alg_values_supported: if readiness.oidc {
            vec!["ES256"]
        } else {
            vec![]
        },
        code_challenge_methods_supported: if readiness.interactive {
            vec!["S256"]
        } else {
            vec![]
        },
    }))
}

/// Standard form for introspection/revocation; hints never determine authority.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenLookupForm {
    /// Public client identifier for possession-bound revocation; introspection requires Basic.
    pub client_id: Option<Uuid>,
    /// Presented access or refresh credential.
    pub token: String,
    /// Optional advisory hint; unknown values are ignored.
    pub token_type_hint: Option<String>,
}
/// Inactive results contain only active=false, regardless of absence or foreign ownership.
#[derive(Serialize, ToSchema)]
pub struct Introspection {
    /// Current online validity.
    pub active: bool,
    /// Owning client, only for active tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<Uuid>,
    /// Subject, only for active tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// Immutable issuer, only for active tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    /// Resource audiences, only for active tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Vec<String>>,
    /// Exact scope values, only for active tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Exclusive expiry, only for active tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    /// Proof binding, only when present on an active token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
}
/// Public proof binding for resource-server enforcement.
#[derive(Serialize, ToSchema)]
pub struct Confirmation {
    /// Public-key thumbprint.
    pub jkt: String,
}
/// Shared authenticated token operation transport.
async fn lookup(
    state: Arc<BusinessState>,
    directory: Uuid,
    headers: HeaderMap,
    form: Result<Form<TokenLookupForm>, axum::extract::rejection::FormRejection>,
    revoke: bool,
) -> Result<Response, ProtocolError> {
    use customer_identity_application::protocol::{InspectToken, TokenInspection};
    let Form(form) = form.map_err(|_| ProtocolError::InvalidRequest)?;
    if form.token.len() > 16384 || form.token_type_hint.as_ref().is_some_and(|s| s.len() > 100) {
        return Err(ProtocolError::InvalidRequest);
    }
    let (client, secret) = if headers.contains_key("authorization") {
        let (client, secret) = basic(&headers)?;
        if form.client_id.is_some_and(|id| id != *client.as_uuid()) {
            return Err(ProtocolError::InvalidClient);
        }
        (client, Some(secret))
    } else if revoke {
        (
            IdentityId::from_uuid(form.client_id.ok_or(ProtocolError::InvalidClient)?),
            None,
        )
    } else {
        return Err(ProtocolError::InvalidClient);
    };
    let request = InspectToken {
        directory: IdentityDirectoryId::from_uuid(directory),
        client,
        secret: secret.as_ref(),
        token: &form.token,
    };
    let store = state.signing.as_ref().ok_or(ProtocolError::Unavailable)?;
    if revoke {
        store.revoke_token(request).await?;
        return Ok(([("cache-control", "no-store")], StatusCode::OK).into_response());
    }
    let active = store.introspect(request).await?;
    Ok(no_store(match active {
        Some(token) => Introspection {
            active: true,
            client_id: Some(*token.client.as_uuid()),
            sub: Some(token.subject),
            iss: Some(token.issuer),
            aud: Some(token.audiences),
            scope: Some(token.scope),
            exp: Some(token.expires_at),
            cnf: token.proof_thumbprint.map(|jkt| Confirmation { jkt }),
        },
        None => Introspection {
            active: false,
            client_id: None,
            sub: None,
            iss: None,
            aud: None,
            scope: None,
            exp: None,
            cnf: None,
        },
    }))
}
/// Authenticates the owning client before returning current token validity.
#[utoipa::path(post,operation_id="protocol_introspect",path="/directories/{identity_directory_id}/oauth/introspect",params(("identity_directory_id"=Uuid,Path)),request_body(content=TokenLookupForm,content_type="application/x-www-form-urlencoded"),responses((status=200,description="Current validity",body=Introspection),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid client",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn introspect(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    form: Result<Form<TokenLookupForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    lookup(state, directory, headers, form, false)
        .await
        .unwrap_or_else(protocol_error)
}
/// Revokes owned tokens idempotently without disclosing unknown tokens.
#[utoipa::path(post,operation_id="protocol_revoke",path="/directories/{identity_directory_id}/oauth/revoke",params(("identity_directory_id"=Uuid,Path)),request_body(content=TokenLookupForm,content_type="application/x-www-form-urlencoded"),responses((status=200,description="Revocation accepted"),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid client",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn revoke(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    form: Result<Form<TokenLookupForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    lookup(state, directory, headers, form, true)
        .await
        .unwrap_or_else(protocol_error)
}

/// OIDC claims filtered by current token scope and current identity evidence.
#[derive(Serialize, ToSchema)]
pub struct UserInfo {
    /// Stable directory-local identity.
    pub sub: Uuid,
    /// Present only under profile scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Present only under email scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Present only alongside the verified email claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}
/// Reads claims only after current grant, session, authority and proof validation.
#[utoipa::path(get,operation_id="protocol_userinfo",path="/directories/{identity_directory_id}/oidc/userinfo",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Current approved user claims",body=UserInfo),(status=401,description="Invalid access credential",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn userinfo(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    use customer_identity_application::protocol::{UserInfoReader, UserInfoRequest};
    let result = async {
        if headers.get_all("authorization").iter().count() != 1
            || headers.get_all("dpop").iter().count() > 1
        {
            return Err(ProtocolError::InvalidGrant);
        }
        let (scheme, token) = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split_once(' '))
            .ok_or(ProtocolError::InvalidGrant)?;
        if !scheme.eq_ignore_ascii_case("bearer") && !scheme.eq_ignore_ascii_case("dpop") {
            return Err(ProtocolError::InvalidGrant);
        }
        let proof = headers
            .get("dpop")
            .map(|v| v.to_str().map_err(|_| ProtocolError::InvalidProof))
            .transpose()?;
        state
            .signing
            .as_ref()
            .ok_or(ProtocolError::Unavailable)?
            .user_info(UserInfoRequest {
                directory: IdentityDirectoryId::from_uuid(directory),
                access_token: token,
                proof_scheme: scheme.eq_ignore_ascii_case("dpop"),
                dpop: proof,
            })
            .await
    }
    .await;
    match result {
        Ok(claims) => no_store(UserInfo {
            sub: *claims.subject.as_uuid(),
            email_verified: claims.email.as_ref().map(|_| true),
            name: claims.name,
            email: claims.email,
        }),
        Err(ProtocolError::Unavailable) => protocol_error(ProtocolError::Unavailable),
        Err(_) => {
            let mut response = ApiError(StatusCode::UNAUTHORIZED, "invalid_token").into_response();
            response.headers_mut().insert(
                "www-authenticate",
                "Bearer error=\"invalid_token\"".parse().unwrap(),
            );
            response
        }
    }
}

/// RP logout accepts signed evidence and exact registered optional return destinations.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LogoutForm {
    /// Previously issued OIDC ID token.
    pub id_token_hint: String,
    /// Optional exact registered post-logout URI.
    pub post_logout_redirect_uri: Option<String>,
    /// Optional RP correlation state.
    pub state: Option<String>,
}
/// Session revocation completed; the UI may redirect only to the returned destination.
#[derive(Serialize, ToSchema)]
pub struct LogoutResult {
    /// Optional registered return destination with RP state.
    pub redirect_uri: Option<String>,
}
/// Atomically revokes the signed hint's session and every associated family.
#[utoipa::path(post,operation_id="protocol_logout",path="/directories/{identity_directory_id}/oidc/logout",params(("identity_directory_id"=Uuid,Path)),request_body(content=LogoutForm,content_type="application/x-www-form-urlencoded"),responses((status=200,description="Session revoked",body=LogoutResult),(status=400,description="Invalid hint or return URI",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn logout(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    form: Result<Form<LogoutForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    use customer_identity_application::protocol::{LogoutRequest, RelyingPartyLogout};
    let result = async {
        let Form(form) = form.map_err(|_| ProtocolError::InvalidRequest)?;
        state
            .signing
            .as_ref()
            .ok_or(ProtocolError::Unavailable)?
            .logout(LogoutRequest {
                directory: IdentityDirectoryId::from_uuid(directory),
                id_token_hint: &form.id_token_hint,
                post_logout_redirect_uri: form.post_logout_redirect_uri.as_deref(),
                state: form.state.as_deref(),
            })
            .await
    }
    .await;
    match result {
        Ok(redirect_uri) => no_store(LogoutResult { redirect_uri }),
        Err(error) => protocol_error(error),
    }
}
