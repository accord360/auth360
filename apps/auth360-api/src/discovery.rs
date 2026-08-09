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
    let operator_enabled = state.security().operator_access_enabled
        && state.security().operator_realm_id.as_deref() == Some(realm.id.as_str());
    let metadata = AuthorizationServerMetadata {
        issuer: issuer.clone(),
        jwks_uri: format!("{issuer}/jwks.json"),
        authorization_endpoint: operator_enabled.then(|| format!("{issuer}/oauth2/authorize")),
        token_endpoint: operator_enabled.then(|| format!("{issuer}/oauth2/token")),
        response_types_supported: if operator_enabled {
            vec!["code".into()]
        } else {
            Vec::new()
        },
        grant_types_supported: if operator_enabled {
            vec!["authorization_code".into(), "refresh_token".into()]
        } else {
            Vec::new()
        },
        code_challenge_methods_supported: if operator_enabled {
            vec!["S256".into()]
        } else {
            Vec::new()
        },
        token_endpoint_auth_methods_supported: if operator_enabled {
            vec!["client_secret_basic".into()]
        } else {
            Vec::new()
        },
    };
    Ok((
        cache_headers(format!(
            "metadata-{}-{}",
            realm.config_revision, realm.key_set_revision
        ))?,
        Json(metadata),
    ))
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
