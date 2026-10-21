use crate::contracts::oauth::{AuthorizationServerMetadata, JwkSet, OidcProviderMetadata};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, header},
    response::IntoResponse,
    routing::get,
};
use serde_json::Value;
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
            get(openid_configuration),
        )
}

#[derive(FromRow)]
struct DiscoveryRealm {
    id: String,
    slug: String,
    config_revision: i64,
    key_set_revision: i64,
}

#[utoipa::path(get, path = "/.well-known/oauth-authorization-server/realms/{slug}", params(("slug" = String, Path)), responses((status = 200, description = "Public Realm metadata", body = AuthorizationServerMetadata), (status = 404, description = "Realm or protocol unavailable", body = crate::contracts::errors::ControlErrorResponse)))]
async fn authorization_server_metadata(
    State(state): State<AppState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse, KernelError> {
    let realm = active_realm(&state, &slug).await?;
    let issuer = state.security().realm_issuer(&realm.slug);
    let issuance_ready = crate::signing::usable_key_count(state.db(), &state, &realm.id).await? > 0
        && protocol_issuance_ready(state.db(), &realm.id).await?;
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
        vec![
            "authorization_code".to_owned(),
            "refresh_token".to_owned(),
            "client_credentials".to_owned(),
        ]
    } else {
        Vec::new()
    };
    let challenge_methods = if issuance_ready {
        vec!["S256".to_owned()]
    } else {
        Vec::new()
    };
    // The response mode this realm's authorization endpoint actually implements. Kept as a Vec of
    // one rather than a bool so a future additional mode (e.g. `fragment`) is purely additive.
    let response_modes = if issuance_ready {
        vec!["query".to_owned()]
    } else {
        Vec::new()
    };
    let scopes_supported = scopes_supported(&state, &realm.id, issuance_ready).await?;
    let metadata = AuthorizationServerMetadata {
        issuer: issuer.clone(),
        jwks_uri: format!("{issuer}/jwks.json"),
        authorization_endpoint: issuance_ready.then(|| format!("{issuer}/oauth/authorize")),
        token_endpoint: issuance_ready.then(|| format!("{issuer}/oauth/token")),
        response_types_supported: response_types,
        grant_types_supported: grant_types,
        code_challenge_methods_supported: challenge_methods,
        token_endpoint_auth_methods_supported: authentication_methods,
        response_modes_supported: response_modes,
        scopes_supported: scopes_supported.clone(),
        revocation_endpoint: issuance_ready.then(|| format!("{issuer}/oauth/revoke")),
        introspection_endpoint: issuance_ready.then(|| format!("{issuer}/oauth/introspect")),
    };
    Ok((
        cache_headers(format!(
            "metadata-{}-{}-{}",
            realm.config_revision,
            realm.key_set_revision,
            scopes_supported.join(",")
        ))?,
        Json(metadata),
    ))
}

/// Every scope name defined by an active resource server in the realm, deduplicated and sorted.
/// A realm not yet ready to issue advertises no scopes, matching every other field on the
/// metadata document.
async fn scopes_supported(
    state: &AppState,
    realm_id: &str,
    issuance_ready: bool,
) -> Result<Vec<String>, KernelError> {
    if !issuance_ready {
        return Ok(Vec::new());
    }
    let mut scopes: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT r.slug || ':' || s.name AS name
         FROM scopes s
         JOIN resource_servers r
           ON r.realm_id = s.realm_id AND r.id = s.resource_server_id AND r.status = 'active'
         WHERE s.realm_id = $1 AND r.slug IS NOT NULL
         ORDER BY name",
    )
    .bind(realm_id)
    .fetch_all(state.db())
    .await
    .map_err(KernelError::from)?;
    scopes.extend(
        crate::contracts::scopes::INTRINSIC_OIDC_SCOPES
            .iter()
            .map(|scope| (*scope).to_owned()),
    );
    scopes.sort();
    scopes.dedup();
    Ok(scopes)
}

/// One conservative Realm-scoped predicate used by both public discovery and the administrator's
/// onboarding checklist. A Realm is ready only when it has the cutover, an active signing key,
/// and at least one complete interactive or machine flow. This avoids advertising endpoints for a
/// half-configured Client and prevents the console from disagreeing with discovery.
pub(crate) async fn protocol_issuance_ready<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    realm_id: &str,
) -> Result<bool, KernelError> {
    sqlx::query_scalar(
        "SELECT
            EXISTS(
                SELECT 1 FROM identity_plane_migration_gate
                WHERE singleton=TRUE AND phase IN ('cutover', 'cleaned')
            )
            AND EXISTS(SELECT 1 FROM realms WHERE id=$1 AND status='active' AND scope_authorization_model='active')
            AND EXISTS(
                SELECT 1 FROM signing_keys
                WHERE realm_id=$1 AND status='active' AND not_before<=NOW()
                  AND (sign_until IS NULL OR sign_until>NOW())
            )
            AND (
                EXISTS(
                    SELECT 1 FROM oauth_clients c
                    WHERE c.realm_id=$1 AND c.status='active'
                      AND c.grant_types @> ARRAY['authorization_code','refresh_token']::TEXT[]
                      AND c.require_pkce
                      AND ((c.client_type='public' AND c.token_endpoint_auth_method='none')
                        OR (c.client_type='confidential' AND c.token_endpoint_auth_method='client_secret_basic'))
                      AND EXISTS(SELECT 1 FROM client_redirect_uris u WHERE u.realm_id=c.realm_id AND u.client_id=c.id)
                      AND EXISTS(
                          SELECT 1 FROM client_scope_mappings m
                          JOIN scopes s ON s.realm_id=m.realm_id AND s.id=m.scope_id
                          JOIN resource_servers r ON r.realm_id=s.realm_id AND r.id=s.resource_server_id
                          WHERE m.realm_id=c.realm_id AND m.client_id=c.id AND r.status='active'
                      )
                      AND EXISTS(
                          SELECT 1 FROM realm_users u
                          WHERE u.realm_id=c.realm_id AND u.status='active'
                            AND EXISTS(SELECT 1 FROM realm_user_credentials d
                                WHERE d.realm_id=u.realm_id AND d.realm_user_id=u.id
                                  AND d.status='active' AND d.revoked_at IS NULL)
                      )
                )
                OR EXISTS(
                    SELECT 1 FROM oauth_clients c
                    WHERE c.realm_id=$1 AND c.status='active'
                      AND c.grant_types = ARRAY['client_credentials']::TEXT[]
                      AND c.client_type='confidential' AND c.token_endpoint_auth_method='client_secret_basic'
                      AND EXISTS(SELECT 1 FROM client_credentials d WHERE d.realm_id=c.realm_id AND d.client_id=c.id AND d.status='active' AND d.revoked_at IS NULL AND (d.expires_at IS NULL OR d.expires_at>NOW()))
                      AND EXISTS(
                          SELECT 1 FROM client_scope_mappings m
                          JOIN scopes s ON s.realm_id=m.realm_id AND s.id=m.scope_id
                          JOIN resource_servers r ON r.realm_id=s.realm_id AND r.id=s.resource_server_id
                          WHERE m.realm_id=c.realm_id AND m.client_id=c.id AND r.status='active'
                      )
                )
            )
            AND NOT EXISTS(
                SELECT 1 FROM oauth_clients
                WHERE realm_id=$1 AND status='active'
                  AND (
                    (grant_types @> ARRAY['authorization_code']::TEXT[] AND
                     (NOT require_pkce OR NOT (
                        (client_type='public' AND token_endpoint_auth_method='none') OR
                        (client_type='confidential' AND token_endpoint_auth_method='client_secret_basic')
                     )))
                    OR (grant_types @> ARRAY['client_credentials']::TEXT[] AND
                        NOT (client_type='confidential' AND token_endpoint_auth_method='client_secret_basic'))
                  )
            )",
    )
    .bind(realm_id)
    .fetch_one(executor)
    .await
    .map_err(Into::into)
}

#[utoipa::path(get, path = "/realms/{slug}/jwks.json", params(("slug" = String, Path)), responses((status = 200, description = "Public Realm metadata", body = JwkSet), (status = 404, description = "Realm or protocol unavailable", body = crate::contracts::errors::ControlErrorResponse)))]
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

/// OpenID Provider discovery. Gated on the same readiness the OAuth metadata endpoint uses: an
/// active signing key and a fully issuance-capable Client set. ID token issuance and UserInfo have
/// no separate per-realm toggle, so "OIDC ready" and "OAuth issuance ready" are the same
/// condition; a realm that is not ready gets a not-found response rather than a partial document,
/// exactly like the OAuth metadata endpoint's own "not yet ready" behavior.
#[utoipa::path(get, path = "/realms/{slug}/.well-known/openid-configuration", params(("slug" = String, Path)), responses((status = 200, description = "Public Realm metadata", body = OidcProviderMetadata), (status = 404, description = "Realm or protocol unavailable", body = crate::contracts::errors::ControlErrorResponse)))]
async fn openid_configuration(
    State(state): State<AppState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse, KernelError> {
    let realm = active_realm(&state, &slug).await?;
    if crate::signing::usable_key_count(state.db(), &state, &realm.id).await? == 0
        || !protocol_issuance_ready(state.db(), &realm.id).await?
    {
        return Err(KernelError::not_found("OpenID Provider configuration"));
    }
    let issuer = state.security().realm_issuer(&realm.slug);

    let mut scopes = scopes_supported(&state, &realm.id, true).await?;
    if !scopes.iter().any(|scope| scope == "openid") {
        scopes.push("openid".to_owned());
        scopes.sort();
    }

    let metadata = OidcProviderMetadata {
        issuer: issuer.clone(),
        jwks_uri: format!("{issuer}/jwks.json"),
        authorization_endpoint: format!("{issuer}/oauth/authorize"),
        token_endpoint: format!("{issuer}/oauth/token"),
        userinfo_endpoint: format!("{issuer}/oidc/userinfo"),
        end_session_endpoint: Some(format!("{issuer}/oidc/logout")),
        scopes_supported: scopes,
        response_types_supported: vec!["code".to_owned()],
        subject_types_supported: vec!["public".to_owned()],
        id_token_signing_alg_values_supported: vec!["ES256".to_owned()],
    };
    Ok((
        cache_headers(format!(
            "oidc-{}-{}",
            realm.config_revision, realm.key_set_revision
        ))?,
        Json(metadata),
    ))
}

async fn active_realm(state: &AppState, slug: &str) -> Result<DiscoveryRealm, KernelError> {
    sqlx::query_as::<_, DiscoveryRealm>(
        "SELECT id, slug, config_revision, key_set_revision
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
