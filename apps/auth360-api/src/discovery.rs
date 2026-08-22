use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, header},
    response::IntoResponse,
    routing::get,
};
use serde_json::Value;
use shared::{AuthorizationServerMetadata, JwkSet};
use sqlx::FromRow;

use crate::{AppState, error::KernelError};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server/realms/{slug}",
            get(authorization_server_metadata),
        )
        .route("/realms/{slug}/jwks.json", get(jwks))
        .route(
            "/realms/{slug}/.well-known/openid-configuration",
            get(oidc_not_available),
        )
}

#[derive(FromRow)]
struct DiscoveryRealm {
    id: String,
    issuer: String,
    config_revision: i64,
    key_set_revision: i64,
}

async fn authorization_server_metadata(
    State(state): State<AppState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse, KernelError> {
    let realm = active_realm(&state, &slug).await?;
    let issuer = realm.issuer.trim_end_matches('/').to_owned();
    let issuance_ready = protocol_issuance_ready(&state, &realm.id).await?;
    let authentication_methods = if issuance_ready {
        sqlx::query_scalar(
            "SELECT DISTINCT token_endpoint_auth_method
             FROM oauth_clients
             WHERE realm_id=$1 AND status='active'
               AND token_endpoint_auth_method IN ('none', 'client_secret_basic')
             ORDER BY token_endpoint_auth_method",
        )
        .bind(&realm.id)
        .fetch_all(state.db())
        .await?
    } else {
        Vec::new()
    };
    let response_types = if issuance_ready {
        vec!["code".to_owned()]
    } else {
        Vec::new()
    };
    let grant_types = if issuance_ready {
        vec!["authorization_code".to_owned(), "refresh_token".to_owned()]
    } else {
        Vec::new()
    };
    let challenge_methods = if issuance_ready {
        vec!["S256".to_owned()]
    } else {
        Vec::new()
    };
    let metadata = AuthorizationServerMetadata {
        issuer: issuer.clone(),
        jwks_uri: format!("{issuer}/jwks.json"),
        authorization_endpoint: issuance_ready.then(|| format!("{issuer}/oauth/authorize")),
        token_endpoint: issuance_ready.then(|| format!("{issuer}/oauth/token")),
        response_types_supported: response_types,
        grant_types_supported: grant_types,
        code_challenge_methods_supported: challenge_methods,
        token_endpoint_auth_methods_supported: authentication_methods,
    };
    Ok((
        cache_headers(format!(
            "metadata-{}-{}",
            realm.config_revision, realm.key_set_revision
        ))?,
        Json(metadata),
    ))
}

/// Discovery remains conservative until the forward-only identity cutover says the new protocol
/// tables are authoritative. An active signing key is required, and every active Client must use
/// a Client-authentication method and grant set the token endpoint actually implements.
pub(crate) async fn protocol_issuance_ready(
    state: &AppState,
    realm_id: &str,
) -> Result<bool, KernelError> {
    sqlx::query_scalar(
        "SELECT
            EXISTS(
                SELECT 1 FROM identity_plane_migration_gate
                WHERE singleton=TRUE AND phase IN ('cutover', 'cleaned')
            )
            AND EXISTS(
                SELECT 1 FROM signing_keys
                WHERE realm_id=$1 AND status='active' AND not_before<=NOW()
                  AND (sign_until IS NULL OR sign_until>NOW())
            )
            AND NOT EXISTS(
                SELECT 1 FROM oauth_clients
                WHERE realm_id=$1 AND status='active'
                  AND (
                    NOT require_pkce
                    OR NOT (grant_types @> ARRAY['authorization_code','refresh_token']::TEXT[])
                    OR NOT (
                        (client_type='public' AND token_endpoint_auth_method='none')
                        OR (client_type='confidential'
                            AND token_endpoint_auth_method='client_secret_basic')
                    )
                  )
            )",
    )
    .bind(realm_id)
    .fetch_one(state.db())
    .await
    .map_err(Into::into)
}

async fn jwks(
    State(state): State<AppState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse, KernelError> {
    let realm = active_realm(&state, &slug).await?;
    let keys: Vec<Value> = sqlx::query_scalar(
        "SELECT public_jwk FROM signing_keys
         WHERE realm_id = $1
           AND (status = 'active'
             OR (status = 'retiring' AND verify_until IS NOT NULL AND verify_until > NOW()))
         ORDER BY created_at, id",
    )
    .bind(&realm.id)
    .fetch_all(state.db())
    .await?;
    if keys.is_empty() {
        tracing::warn!(realm_id = %realm.id, "active realm has no publishable verification keys");
    }
    Ok((
        cache_headers(format!("jwks-{}", realm.key_set_revision))?,
        Json(JwkSet { keys }),
    ))
}

async fn oidc_not_available() -> Result<Json<Value>, KernelError> {
    Err(KernelError::not_found("OpenID Provider configuration"))
}

async fn active_realm(state: &AppState, slug: &str) -> Result<DiscoveryRealm, KernelError> {
    sqlx::query_as::<_, DiscoveryRealm>(
        "SELECT id, issuer, config_revision, key_set_revision
         FROM realms WHERE slug = $1 AND status = 'active'",
    )
    .bind(slug)
    .fetch_optional(state.db())
    .await?
    .ok_or_else(|| KernelError::not_found("realm"))
}

fn cache_headers(etag: String) -> Result<HeaderMap, KernelError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60, stale-if-error=300"),
    );
    headers.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{etag}\"")).map_err(|_| KernelError::Internal)?,
    );
    Ok(headers)
}
