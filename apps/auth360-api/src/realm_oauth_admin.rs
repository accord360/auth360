//! Shared Realm-scoped OAuth administration and safe onboarding projection.
//!
//! Managed and standalone routes intentionally bind the same handlers.  Tenant authority is a
//! route concern; all data queries are constrained by the resolved Realm ID.

use crate::contracts::onboarding::{
    OAuthClientOnboardingSummary, RealmOnboardingItem, RealmOnboardingRealm, RealmOnboardingState,
    RealmOnboardingSummary, RealmProtocolEndpoint, RealmResourceScopeSummary,
};
use crate::contracts::permissions::ConsolePermission;
use crate::contracts::realm::{
    ClientAuthMethod, LifecycleStatus, OAuthApplicationType, OAuthClientType, RealmSecurityConfig,
};
use crate::contracts::scopes::validate_resource_slug;
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, patch, post},
};
use chrono::{DateTime, Utc};

use crate::{
    AppState,
    context::ManagementRequestContext,
    directory::DirectoryQuery,
    domain::{
        client_preset, new_id, validate_audience, validate_client_update, validate_name,
        validate_redirect_uri, validate_scope_name, validate_security_config,
    },
    error::KernelError,
    management_identity::no_store_headers,
    realm_identity::require_realm_authority,
};

pub(crate) fn router() -> Router<AppState> {
    routes("/tenants/{tenant_id}/realms/{realm_id}")
}
pub(crate) fn standalone_router() -> Router<AppState> {
    routes("/realm/{realm_id}")
}
fn routes(prefix: &'static str) -> Router<AppState> {
    Router::new()
        .route(&format!("{prefix}/onboarding"), get(onboarding))
        .route(
            &format!("{prefix}/oauth-clients"),
            get(list_clients).post(create_client),
        )
        .route(
            &format!("{prefix}/oauth-clients/directory"),
            get(client_directory),
        )
        .route(
            &format!("{prefix}/oauth-clients/{{client_id}}"),
            get(read_client).patch(update_client).delete(delete_client),
        )
        .route(
            &format!("{prefix}/oauth-clients/{{client_id}}/redirect-uris"),
            post(add_redirect_uri),
        )
        .route(
            &format!("{prefix}/oauth-clients/{{client_id}}/redirect-uris/{{redirect_uri_id}}"),
            delete(remove_redirect_uri),
        )
        .route(
            &format!("{prefix}/oauth-clients/{{client_id}}/credentials"),
            get(list_credentials).post(create_credential),
        )
        .route(
            &format!("{prefix}/oauth-clients/{{client_id}}/credentials/{{credential_id}}/revoke"),
            post(revoke_credential),
        )
        .route(
            &format!("{prefix}/resources"),
            get(list_resources).post(create_resource),
        )
        .route(
            &format!("{prefix}/resources/directory"),
            get(resource_directory),
        )
        .route(
            &format!("{prefix}/resources/{{resource_id}}"),
            get(read_resource)
                .patch(update_resource)
                .delete(delete_resource),
        )
        .route(
            &format!("{prefix}/resources/{{resource_id}}/summary"),
            get(resource_summary),
        )
        .route(
            &format!("{prefix}/resources/{{resource_id}}/scopes/directory"),
            get(scope_directory),
        )
        .route(&format!("{prefix}/signing-keys"), post(rotate_signing_key))
        .route(
            &format!("{prefix}/resources/{{resource_id}}/scopes"),
            post(create_scope),
        )
        .route(
            &format!("{prefix}/resources/{{resource_id}}/scopes/{{scope_id}}"),
            get(read_scope).patch(update_scope).delete(delete_scope),
        )
        .route(
            &format!("{prefix}/oauth-clients/{{client_id}}/scopes/{{scope_id}}"),
            post(allow_scope).delete(revoke_scope),
        )
        .route(&format!("{prefix}/security"), patch(update_security))
}

#[derive(serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct ClientDirectoryItem {
    id: String,
    name: String,
    application_type: String,
    status: String,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct ClientDirectory {
    items: Vec<ClientDirectoryItem>,
    next_cursor: Option<String>,
}
#[derive(serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct ResourceDirectoryItem {
    id: String,
    slug: Option<String>,
    name: String,
    audience: String,
    status: String,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct ResourceDirectory {
    items: Vec<ResourceDirectoryItem>,
    next_cursor: Option<String>,
}

#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/directory", operation_id = "realm_oauth_client_directory", tag = "Realm directories",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), DirectoryQuery),
    responses((status = 200, description = "Authorized directory page", body = ClientDirectory), (status = 400, description = "Invalid query", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Realm unavailable", body = crate::contracts::errors::ControlErrorResponse)),
    security(("managementSession" = []))
)]
async fn client_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<ClientDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientRead,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let page = query.validate("clients", &realm_id, &["active", "disabled"])?;
    let mut sql = sqlx::QueryBuilder::new(
        "SELECT id,name,application_type,status FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=",
    );
    sql.push_bind(&realm_id);
    page.append(&mut sql);
    let mut items = sql
        .build_query_as::<ClientDirectoryItem>()
        .fetch_all(&mut *tx)
        .await?;
    let more = items.len() > page.limit;
    items.truncate(page.limit);
    let next_cursor = if more {
        items
            .last()
            .map(|item| page.cursor(&item.name, &item.id))
            .transpose()?
    } else {
        None
    };
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(ClientDirectory { items, next_cursor }),
    ))
}

#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/resources/directory", operation_id = "realm_oauth_resource_directory", tag = "Realm directories",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), DirectoryQuery),
    responses((status = 200, description = "Authorized directory page", body = ResourceDirectory), (status = 400, description = "Invalid query", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Realm unavailable", body = crate::contracts::errors::ControlErrorResponse)),
    security(("managementSession" = []))
)]
async fn resource_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<ResourceDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceRead,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let page = query.validate("resources", &realm_id, &["active", "disabled"])?;
    let mut sql = sqlx::QueryBuilder::new(
        "SELECT id,slug,name,audience,status FROM resource_servers WHERE realm_id=",
    );
    sql.push_bind(&realm_id);
    page.append(&mut sql);
    let mut items = sql
        .build_query_as::<ResourceDirectoryItem>()
        .fetch_all(&mut *tx)
        .await?;
    let more = items.len() > page.limit;
    items.truncate(page.limit);
    let next_cursor = if more {
        items
            .last()
            .map(|item| page.cursor(&item.name, &item.id))
            .transpose()?
    } else {
        None
    };
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(ResourceDirectory { items, next_cursor }),
    ))
}

#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}", operation_id = "realm_oauth_read_client", tag = "Realm details",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path)),
    responses((status = 200, description = "Authorized detail", body = ClientView), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse)),
    security(("managementSession" = []))
)]
async fn read_client(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ClientPath {
        tenant_id,
        realm_id,
        client_id,
    }): Path<ClientPath>,
) -> Result<(HeaderMap, Json<ClientView>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientRead,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let row = sqlx::query_as("SELECT id,name,application_type,client_type,token_endpoint_auth_method,grant_types,require_pkce,require_dpop,status,config_revision FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2").bind(&realm_id).bind(&client_id).fetch_optional(&mut *tx).await?.ok_or_else(|| KernelError::not_found("Resource"))?;
    let result = client_view(&mut tx, &realm_id, row).await?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(result)))
}

#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}", operation_id = "realm_oauth_read_resource", tag = "Realm details",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("resource_id" = String, Path)),
    responses((status = 200, description = "Authorized detail", body = ResourceView), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse)),
    security(("managementSession" = []))
)]
async fn read_resource(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ResourcePath {
        tenant_id,
        realm_id,
        resource_id,
    }): Path<ResourcePath>,
) -> Result<(HeaderMap, Json<ResourceView>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceRead,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let row: ResourceRow = sqlx::query_as("SELECT id,name,audience,status,require_dpop,config_revision,slug FROM resource_servers WHERE realm_id=$1 AND id=$2").bind(&realm_id).bind(&resource_id).fetch_optional(&mut *tx).await?.ok_or_else(|| KernelError::not_found("Resource"))?;
    let scopes = resource_scopes(&mut tx, &realm_id, &resource_id).await?;
    let result = ResourceView {
        id: row.0,
        name: row.1,
        audience: row.2,
        status: row.3,
        require_dpop: row.4,
        config_revision: row.5,
        slug: row.6,
        scopes,
    };
    tx.commit().await?;
    Ok((no_store_headers(), Json(result)))
}
#[derive(serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct ResourceMetadata {
    id: String,
    slug: Option<String>,
    name: String,
    audience: String,
    status: String,
    require_dpop: bool,
    config_revision: i64,
    scope_count: i64,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct ScopeDirectory {
    items: Vec<ScopeView>,
    next_cursor: Option<String>,
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/summary", operation_id = "realm_oauth_resource_summary", tag = "Realm resources",
 params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("resource_id" = String, Path)),
 responses((status = 200, description = "Authorized resource projection", body = ResourceMetadata), (status = 400, description = "Invalid query", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn resource_summary(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ResourcePath {
        tenant_id,
        realm_id,
        resource_id,
    }): Path<ResourcePath>,
) -> Result<(HeaderMap, Json<ResourceMetadata>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceRead,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let item = sqlx::query_as::<_, ResourceMetadata>("SELECT id,slug,name,audience,status,require_dpop,config_revision,(SELECT count(*) FROM scopes s WHERE s.realm_id=r.realm_id AND s.resource_server_id=r.id) AS scope_count FROM resource_servers r WHERE realm_id=$1 AND id=$2").bind(&realm_id).bind(&resource_id).fetch_optional(&mut *tx).await?.ok_or_else(|| KernelError::not_found("resource"))?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes/directory", operation_id = "realm_oauth_scope_directory", tag = "Realm resources",
 params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("resource_id" = String, Path), DirectoryQuery),
 responses((status = 200, description = "Authorized resource projection", body = ScopeDirectory), (status = 400, description = "Invalid query", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn scope_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ResourcePath {
        tenant_id,
        realm_id,
        resource_id,
    }): Path<ResourcePath>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<ScopeDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceRead,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    if !sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM resource_servers WHERE realm_id=$1 AND id=$2)",
    )
    .bind(&realm_id)
    .bind(&resource_id)
    .fetch_one(&mut *tx)
    .await?
    {
        return Err(KernelError::not_found("resource"));
    }
    let page = query.validate("scopes", &format!("{realm_id}:{resource_id}"), &[])?;
    let mut sql = sqlx::QueryBuilder::new(
        "SELECT id,name,description,(SELECT r.slug || ':' || scopes.name FROM resource_servers r WHERE r.realm_id=scopes.realm_id AND r.id=scopes.resource_server_id) AS qualified_name FROM scopes WHERE realm_id=",
    );
    sql.push_bind(&realm_id)
        .push(" AND resource_server_id=")
        .push_bind(&resource_id);
    page.append(&mut sql);
    let mut items = sql
        .build_query_as::<ScopeView>()
        .fetch_all(&mut *tx)
        .await?;
    let more = items.len() > page.limit;
    items.truncate(page.limit);
    let next_cursor = if more {
        items
            .last()
            .map(|item| page.cursor(&item.name, &item.id))
            .transpose()?
    } else {
        None
    };
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(ScopeDirectory { items, next_cursor }),
    ))
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}", operation_id = "realm_oauth_read_scope", tag = "Realm resources",
 params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("resource_id" = String, Path), ("scope_id" = String, Path)),
 responses((status = 200, description = "Authorized resource projection", body = ScopeView), (status = 400, description = "Invalid query", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn read_scope(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ResourceScopePath {
        tenant_id,
        realm_id,
        resource_id,
        scope_id,
    }): Path<ResourceScopePath>,
) -> Result<(HeaderMap, Json<ScopeView>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceRead,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let item = sqlx::query_as::<_, ScopeView>("SELECT id,name,description,(SELECT r.slug || ':' || scopes.name FROM resource_servers r WHERE r.realm_id=scopes.realm_id AND r.id=scopes.resource_server_id) AS qualified_name FROM scopes WHERE realm_id=$1 AND resource_server_id=$2 AND id=$3").bind(&realm_id).bind(&resource_id).bind(&scope_id).fetch_optional(&mut *tx).await?.ok_or_else(|| KernelError::not_found("scope"))?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}
#[derive(serde::Deserialize)]
struct RealmPath {
    tenant_id: Option<String>,
    realm_id: String,
}
#[derive(serde::Deserialize)]
struct ClientPath {
    tenant_id: Option<String>,
    realm_id: String,
    client_id: String,
}
#[derive(serde::Deserialize)]
struct ResourcePath {
    tenant_id: Option<String>,
    realm_id: String,
    resource_id: String,
}
#[derive(serde::Deserialize)]
struct ScopePath {
    tenant_id: Option<String>,
    realm_id: String,
    client_id: String,
    scope_id: String,
}
#[derive(serde::Deserialize)]
struct RedirectUriPath {
    tenant_id: Option<String>,
    realm_id: String,
    client_id: String,
    redirect_uri_id: String,
}
#[derive(serde::Deserialize)]
struct CredentialPath {
    tenant_id: Option<String>,
    realm_id: String,
    client_id: String,
    credential_id: String,
}
#[derive(serde::Deserialize)]
struct ResourceScopePath {
    tenant_id: Option<String>,
    realm_id: String,
    resource_id: String,
    scope_id: String,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct SigningKeyView {
    id: String,
    kid: String,
    status: String,
    created_at: String,
}

async fn authorize(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    context: &ManagementRequestContext,
    tenant: Option<&str>,
    realm: &str,
    permission: ConsolePermission,
) -> Result<(), KernelError> {
    require_realm_authority(tx, context, tenant, realm, permission).await
}
async fn realm_exists(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Option<&str>,
    realm: &str,
) -> Result<(), KernelError> {
    let found: Option<String> = match tenant {
        Some(tenant) => sqlx::query_scalar("SELECT r.id FROM tenant_realm_mappings m JOIN realms r ON r.id=m.realm_id WHERE m.tenant_id=$1 AND r.id=$2").bind(tenant).bind(realm).fetch_optional(&mut **tx).await?,
        None => sqlx::query_scalar("SELECT id FROM realms WHERE id=$1").bind(realm).fetch_optional(&mut **tx).await?,
    };
    found
        .ok_or_else(|| KernelError::not_found("realm"))
        .map(|_| ())
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CreateClient {
    name: String,
    application_type: OAuthApplicationType,
    #[serde(default)]
    callback_uri: Option<String>,
    #[serde(default)]
    require_dpop: bool,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct CallbackView {
    id: String,
    redirect_uri: String,
    created_at: String,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct CredentialView {
    id: String,
    status: String,
    created_at: String,
    expires_at: Option<String>,
    revoked_at: Option<String>,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct AllowedScopeView {
    scope_id: String,
    qualified_name: Option<String>,
    name: String,
    resource_server_id: String,
    audience: String,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct ClientView {
    id: String,
    name: String,
    application_type: OAuthApplicationType,
    client_type: OAuthClientType,
    token_endpoint_auth_method: ClientAuthMethod,
    grant_types: Vec<String>,
    require_pkce: bool,
    require_dpop: bool,
    status: LifecycleStatus,
    config_revision: i64,
    callbacks: Vec<CallbackView>,
    allowed_scopes: Vec<AllowedScopeView>,
}
#[derive(sqlx::FromRow)]
struct ClientRow {
    id: String,
    name: String,
    application_type: String,
    client_type: String,
    token_endpoint_auth_method: String,
    grant_types: Vec<String>,
    require_pkce: bool,
    require_dpop: bool,
    status: String,
    config_revision: i64,
}
#[derive(sqlx::FromRow)]
struct OnboardingClientRow {
    id: String,
    name: String,
    application_type: String,
    status: String,
    config_revision: i64,
    callback_count: i64,
    credential_count: i64,
    allowed_scope_count: i64,
}
fn app_type(value: &str) -> Result<OAuthApplicationType, KernelError> {
    serde_json::from_value(serde_json::Value::String(value.into()))
        .map_err(|_| KernelError::Internal)
}
fn lifecycle(value: &str) -> Result<LifecycleStatus, KernelError> {
    serde_json::from_value(serde_json::Value::String(value.into()))
        .map_err(|_| KernelError::Internal)
}
fn client_type(value: &str) -> Result<OAuthClientType, KernelError> {
    serde_json::from_value(serde_json::Value::String(value.into()))
        .map_err(|_| KernelError::Internal)
}
fn auth_method(value: &str) -> Result<ClientAuthMethod, KernelError> {
    serde_json::from_value(serde_json::Value::String(value.into()))
        .map_err(|_| KernelError::Internal)
}
async fn client_view(
    executor: &mut sqlx::PgConnection,
    realm: &str,
    row: ClientRow,
) -> Result<ClientView, KernelError> {
    let callback_rows: Vec<(String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id,redirect_uri,created_at FROM client_redirect_uris WHERE realm_id=$1 AND client_id=$2 ORDER BY redirect_uri",
    )
    .bind(realm)
    .bind(&row.id)
    .fetch_all(&mut *executor)
    .await?;
    let callbacks = callback_rows
        .into_iter()
        .map(|(id, redirect_uri, created_at)| CallbackView {
            id,
            redirect_uri,
            created_at: created_at.to_rfc3339(),
        })
        .collect();
    let scope_rows: Vec<(String, String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT s.id,s.name,s.resource_server_id,r.audience,r.slug || ':' || s.name
         FROM client_scope_mappings m
         JOIN scopes s ON s.realm_id=m.realm_id AND s.id=m.scope_id
         JOIN resource_servers r ON r.realm_id=s.realm_id AND r.id=s.resource_server_id
         WHERE m.realm_id=$1 AND m.client_id=$2 ORDER BY s.name",
    )
    .bind(realm)
    .bind(&row.id)
    .fetch_all(&mut *executor)
    .await?;
    let allowed_scopes = scope_rows
        .into_iter()
        .map(
            |(scope_id, name, resource_server_id, audience, qualified_name)| AllowedScopeView {
                qualified_name,
                scope_id,
                name,
                resource_server_id,
                audience,
            },
        )
        .collect();
    Ok(ClientView {
        id: row.id,
        name: row.name,
        application_type: app_type(&row.application_type)?,
        client_type: client_type(&row.client_type)?,
        token_endpoint_auth_method: auth_method(&row.token_endpoint_auth_method)?,
        grant_types: row.grant_types,
        require_pkce: row.require_pkce,
        require_dpop: row.require_dpop,
        status: lifecycle(&row.status)?,
        config_revision: row.config_revision,
        callbacks,
        allowed_scopes,
    })
}
#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients", operation_id = "realm_oauth_list_clients", tag = "Realm OAuth Clients",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = Vec<ClientView>),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Client or Realm unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration revision conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn list_clients(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
) -> Result<(HeaderMap, Json<Vec<ClientView>>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientRead,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let rows=sqlx::query_as("SELECT id,name,application_type,client_type,token_endpoint_auth_method,grant_types,require_pkce,require_dpop,status,config_revision FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 ORDER BY name,id LIMIT 100").bind(&realm_id).fetch_all(&mut *tx).await?;
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        result.push(client_view(&mut tx, &realm_id, row).await?);
    }
    tx.commit().await?;
    Ok((no_store_headers(), Json(result)))
}
#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients", operation_id = "realm_oauth_create_client", tag = "Realm OAuth Clients",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),
    request_body = CreateClient,
    responses(
        (status = 201, description = "Success", body = ClientView),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Client or Realm unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration revision conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn create_client(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Json(input): Json<CreateClient>,
) -> Result<(StatusCode, HeaderMap, Json<ClientView>), KernelError> {
    let name = validate_name(&input.name)?;
    let preset = client_preset(input.application_type);
    if let Some(uri) = input.callback_uri.as_deref() {
        validate_redirect_uri(uri)?;
    } else if input.application_type != OAuthApplicationType::MachineToMachine {
        return Err(KernelError::field_validation(
            "callback_uri",
            "interactive clients require an exact callback URI",
        ));
    }
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let id = new_id("cli");
    sqlx::query("INSERT INTO oauth_clients(id,realm_id,name,application_type,client_type,token_endpoint_auth_method,grant_types,require_pkce,require_dpop) VALUES($1,$2,$3,$4,$5,$6,$7,TRUE,$8)").bind(&id).bind(&realm_id).bind(&name).bind(serde_json::to_value(input.application_type).unwrap().as_str().unwrap()).bind(serde_json::to_value(preset.client_type).unwrap().as_str().unwrap()).bind(serde_json::to_value(preset.token_endpoint_auth_method).unwrap().as_str().unwrap()).bind(&preset.grant_types).bind(input.require_dpop).execute(&mut *tx).await?;
    if let Some(uri) = input.callback_uri {
        sqlx::query("INSERT INTO client_redirect_uris(id,realm_id,client_id,redirect_uri) VALUES($1,$2,$3,$4)").bind(new_id("rdu")).bind(&realm_id).bind(&id).bind(uri).execute(&mut *tx).await?;
    }
    let row=sqlx::query_as("SELECT id,name,application_type,client_type,token_endpoint_auth_method,grant_types,require_pkce,require_dpop,status,config_revision FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2").bind(&realm_id).bind(&id).fetch_one(&mut *tx).await?;
    let view = client_view(&mut tx, &realm_id, row).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, no_store_headers(), Json(view)))
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct UpdateClient {
    expected_revision: i64,
    name: String,
    status: LifecycleStatus,
    application_type: OAuthApplicationType,
    client_type: OAuthClientType,
    token_endpoint_auth_method: ClientAuthMethod,
    grant_types: Vec<String>,
    require_pkce: bool,
    require_dpop: bool,
}
#[utoipa::path(
    patch, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}", operation_id = "realm_oauth_update_client", tag = "Realm OAuth Clients",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path)),
    request_body = UpdateClient,
    responses(
        (status = 200, description = "Success", body = ClientView),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Client or Realm unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration revision conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn update_client(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ClientPath {
        tenant_id,
        realm_id,
        client_id,
    }): Path<ClientPath>,
    Json(input): Json<UpdateClient>,
) -> Result<(HeaderMap, Json<ClientView>), KernelError> {
    let name = validate_name(&input.name)?;
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    // Locks the target row before the credential-existence check so a concurrent
    // `create_credential` on the same client cannot interleave between this read and the
    // update below.
    let _locked: Option<String> =
        sqlx::query_scalar("SELECT id FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2 FOR UPDATE")
            .bind(&realm_id)
            .bind(&client_id)
            .fetch_optional(&mut *tx)
            .await?;
    let credential_exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM client_credentials WHERE realm_id=$1 AND client_id=$2 AND status='active' AND revoked_at IS NULL)").bind(&realm_id).bind(&client_id).fetch_one(&mut *tx).await?;
    validate_client_update(
        input.application_type,
        input.client_type,
        input.token_endpoint_auth_method,
        &input.grant_types,
        input.require_pkce,
        credential_exists,
    )?;
    let changed=sqlx::query("UPDATE oauth_clients SET name=$3,status=$4,application_type=$5,client_type=$6,token_endpoint_auth_method=$7,grant_types=$8,require_pkce=$9,require_dpop=$10,config_revision=config_revision+1,updated_at=NOW() WHERE realm_id=$1 AND id=$2 AND deleted_at IS NULL AND config_revision=$11").bind(&realm_id).bind(&client_id).bind(name).bind(serde_json::to_value(input.status).unwrap().as_str().unwrap()).bind(serde_json::to_value(input.application_type).unwrap().as_str().unwrap()).bind(serde_json::to_value(input.client_type).unwrap().as_str().unwrap()).bind(serde_json::to_value(input.token_endpoint_auth_method).unwrap().as_str().unwrap()).bind(&input.grant_types).bind(input.require_pkce).bind(input.require_dpop).bind(input.expected_revision).execute(&mut *tx).await?;
    if changed.rows_affected() == 0 {
        return Err(KernelError::revision_conflict(
            "the client changed since it was read",
            input.expected_revision,
        ));
    }
    let row=sqlx::query_as("SELECT id,name,application_type,client_type,token_endpoint_auth_method,grant_types,require_pkce,require_dpop,status,config_revision FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2").bind(&realm_id).bind(&client_id).fetch_one(&mut *tx).await?;
    let view = client_view(&mut tx, &realm_id, row).await?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(view)))
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct RedirectInput {
    redirect_uri: String,
}
#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/redirect-uris", operation_id = "realm_oauth_add_redirect_uri", tag = "Realm OAuth Clients",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path)),
    request_body = RedirectInput,
    responses(
        (status = 201, description = "Callback registered; empty response body"),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Client or Realm unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration revision conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn add_redirect_uri(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ClientPath {
        tenant_id,
        realm_id,
        client_id,
    }): Path<ClientPath>,
    Json(input): Json<RedirectInput>,
) -> Result<(StatusCode, HeaderMap), KernelError> {
    validate_redirect_uri(&input.redirect_uri)?;
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    let found:Option<String>=sqlx::query_scalar("SELECT id FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2 AND NOT (grant_types @> ARRAY['client_credentials']::TEXT[])").bind(&realm_id).bind(&client_id).fetch_optional(&mut *tx).await?;
    if found.is_none() {
        return Err(KernelError::not_found("client"));
    }
    sqlx::query("INSERT INTO client_redirect_uris(id,realm_id,client_id,redirect_uri) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING").bind(new_id("rdu")).bind(&realm_id).bind(&client_id).bind(input.redirect_uri).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, no_store_headers()))
}
#[utoipa::path(
    delete, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/redirect-uris/{redirect_uri_id}", operation_id = "realm_oauth_remove_redirect_uri", tag = "Realm OAuth Clients",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path), ("redirect_uri_id" = String, Path)),
    responses(
        (status = 200, description = "Updated Client", body = ClientView),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Client or Realm unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration revision conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn remove_redirect_uri(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RedirectUriPath {
        tenant_id,
        realm_id,
        client_id,
        redirect_uri_id,
    }): Path<RedirectUriPath>,
) -> Result<(HeaderMap, Json<ClientView>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    let client_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2)",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .fetch_one(&mut *tx)
    .await?;
    if !client_exists {
        return Err(KernelError::not_found("client"));
    }
    sqlx::query("DELETE FROM client_redirect_uris WHERE realm_id=$1 AND client_id=$2 AND id=$3")
        .bind(&realm_id)
        .bind(&client_id)
        .bind(&redirect_uri_id)
        .execute(&mut *tx)
        .await?;
    let row=sqlx::query_as("SELECT id,name,application_type,client_type,token_endpoint_auth_method,grant_types,require_pkce,require_dpop,status,config_revision FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2").bind(&realm_id).bind(&client_id).fetch_one(&mut *tx).await?;
    let view = client_view(&mut tx, &realm_id, row).await?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(view)))
}
#[derive(serde::Deserialize, utoipa::ToSchema)]
struct CredentialInput {
    expires_at: Option<String>,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct CreatedCredential {
    id: String,
    secret: String,
    expires_at: Option<String>,
}
#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials", operation_id = "realm_oauth_create_credential", tag = "Realm OAuth Clients",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path)),
    request_body = CredentialInput,
    responses(
        (status = 201, description = "Success", body = CreatedCredential),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Client or Realm unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration revision conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn create_credential(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ClientPath {
        tenant_id,
        realm_id,
        client_id,
    }): Path<ClientPath>,
    Json(input): Json<CredentialInput>,
) -> Result<(StatusCode, HeaderMap, Json<CreatedCredential>), KernelError> {
    let expiry = input
        .expires_at
        .as_deref()
        .map(|value| {
            DateTime::parse_from_rfc3339(value)
                .map(|value| value.with_timezone(&Utc))
                .map_err(|_| {
                    KernelError::field_validation(
                        "expires_at",
                        "expires_at must be RFC3339 in the future",
                    )
                })
        })
        .transpose()?;
    if expiry.is_some_and(|value| value <= Utc::now()) {
        return Err(KernelError::field_validation(
            "expires_at",
            "expires_at must be in the future",
        ));
    }
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    // Locks the target row, regardless of its current type, before checking that type — so a
    // concurrent `update_client` downgrading this client to public cannot commit between this
    // check and the credential insert below.
    let client_type: Option<String> = sqlx::query_scalar(
        "SELECT client_type FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .fetch_optional(&mut *tx)
    .await?;
    if client_type.as_deref() != Some("confidential") {
        return Err(KernelError::not_found("client"));
    }
    let id = new_id("crd");
    let handle =
        crate::auth_mechanics::verifier::generate_handle(&mut |buf| state.fill_random(buf), "sec")?;
    let secret = format!("{id}.{handle}");
    let verifier = crate::oauth::client_secret_verifier(&state, secret.as_bytes())?;
    sqlx::query("INSERT INTO client_credentials(id,realm_id,client_id,secret_verifier,expires_at) VALUES($1,$2,$3,$4,$5)").bind(&id).bind(&realm_id).bind(&client_id).bind(verifier).bind(expiry).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(CreatedCredential {
            id,
            secret,
            expires_at: input.expires_at,
        }),
    ))
}
type CredentialRow = (
    String,
    String,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
);
fn credential_view(
    (id, status, created_at, expires_at, revoked_at): CredentialRow,
) -> CredentialView {
    CredentialView {
        id,
        status,
        created_at: created_at.to_rfc3339(),
        expires_at: expires_at.map(|value| value.to_rfc3339()),
        revoked_at: revoked_at.map(|value| value.to_rfc3339()),
    }
}
#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials", operation_id = "realm_oauth_list_credentials", tag = "Realm OAuth Clients",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = Vec<CredentialView>),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Client or Realm unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration revision conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn list_credentials(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ClientPath {
        tenant_id,
        realm_id,
        client_id,
    }): Path<ClientPath>,
) -> Result<(HeaderMap, Json<Vec<CredentialView>>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientRead,
    )
    .await?;
    let client_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2)",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .fetch_one(&mut *tx)
    .await?;
    if !client_exists {
        return Err(KernelError::not_found("client"));
    }
    let rows: Vec<CredentialRow> =
        sqlx::query_as("SELECT id,status,created_at,expires_at,revoked_at FROM client_credentials WHERE realm_id=$1 AND client_id=$2 ORDER BY created_at DESC")
            .bind(&realm_id)
            .bind(&client_id)
            .fetch_all(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(rows.into_iter().map(credential_view).collect()),
    ))
}
#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials/{credential_id}/revoke", operation_id = "realm_oauth_revoke_credential", tag = "Realm OAuth Clients",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path), ("credential_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = CredentialView),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Client or Realm unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration revision conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn revoke_credential(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(CredentialPath {
        tenant_id,
        realm_id,
        client_id,
        credential_id,
    }): Path<CredentialPath>,
) -> Result<(HeaderMap, Json<CredentialView>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    let row: Option<CredentialRow> = sqlx::query_as(
        "UPDATE client_credentials SET status='disabled', revoked_at=NOW()
         WHERE realm_id=$1 AND client_id=$2 AND id=$3 AND revoked_at IS NULL
         RETURNING id,status,created_at,expires_at,revoked_at",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&credential_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Err(KernelError::not_found("credential"));
    };
    tx.commit().await?;
    Ok((no_store_headers(), Json(credential_view(row))))
}

#[allow(dead_code)]
#[derive(utoipa::ToSchema)]
struct OAuthCreatedId {
    id: String,
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CreateResource {
    slug: String,
    name: String,
    audience: String,
    #[serde(default)]
    require_dpop: bool,
}
#[derive(serde::Deserialize, utoipa::ToSchema)]
struct CreateScope {
    name: String,
    description: String,
}
#[derive(serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct ScopeView {
    id: String,
    qualified_name: Option<String>,
    name: String,
    description: String,
}
type ResourceRow = (String, String, String, String, bool, i64, Option<String>);

#[derive(serde::Serialize, utoipa::ToSchema)]
struct ResourceView {
    id: String,
    slug: Option<String>,
    name: String,
    audience: String,
    status: String,
    require_dpop: bool,
    config_revision: i64,
    scopes: Vec<ScopeView>,
}
async fn resource_scopes(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    realm_id: &str,
    resource_id: &str,
) -> Result<Vec<ScopeView>, KernelError> {
    let scope_rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id,name,description,(SELECT r.slug || ':' || scopes.name FROM resource_servers r WHERE r.realm_id=scopes.realm_id AND r.id=scopes.resource_server_id) AS qualified_name FROM scopes WHERE realm_id=$1 AND resource_server_id=$2 ORDER BY name,id",
    )
    .bind(realm_id)
    .bind(resource_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(scope_rows
        .into_iter()
        .map(|(id, name, description, qualified_name)| ScopeView {
            qualified_name,
            id,
            name,
            description,
        })
        .collect())
}
#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/resources", operation_id = "realm_oauth_admin_list_resources", tag = "realm_oauth_admin",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = Vec<ResourceView>),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn list_resources(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
) -> Result<(HeaderMap, Json<Vec<ResourceView>>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceRead,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let rows: Vec<ResourceRow> = sqlx::query_as(
        "SELECT id,name,audience,status,require_dpop,config_revision,slug FROM resource_servers WHERE realm_id=$1 ORDER BY name,id LIMIT 100",
    )
    .bind(&realm_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut result = Vec::with_capacity(rows.len());
    for (id, name, audience, status, require_dpop, config_revision, slug) in rows {
        let scopes = resource_scopes(&mut tx, &realm_id, &id).await?;
        result.push(ResourceView {
            id,
            name,
            audience,
            status,
            require_dpop,
            config_revision,
            slug,
            scopes,
        });
    }
    tx.commit().await?;
    Ok((no_store_headers(), Json(result)))
}
#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/resources", operation_id = "realm_oauth_admin_create_resource", tag = "realm_oauth_admin",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),
    request_body = CreateResource,
    responses(
        (status = 201, description = "Success", body = OAuthCreatedId),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn create_resource(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Json(input): Json<CreateResource>,
) -> Result<(StatusCode, HeaderMap, Json<serde_json::Value>), KernelError> {
    validate_resource_slug(&input.slug)?;
    let name = validate_name(&input.name)?;
    validate_audience(&input.audience)?;
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceManage,
    )
    .await?;
    let id = new_id("res");
    sqlx::query("INSERT INTO resource_servers(id,realm_id,name,audience,require_dpop,slug) VALUES($1,$2,$3,$4,$5,$6)").bind(&id).bind(&realm_id).bind(name).bind(input.audience).bind(input.require_dpop).bind(&input.slug).execute(&mut *tx).await.map_err(|error|KernelError::from_write(error,"resource audience or slug already exists"))?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(serde_json::json!({"id":id})),
    ))
}
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct UpdateResource {
    expected_revision: i64,
    name: String,
    audience: String,
    require_dpop: bool,
    status: LifecycleStatus,
}
#[utoipa::path(patch, path = "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("resource_id" = String, Path)), request_body = UpdateResource, responses((status = 200, description = "Success", body = ResourceView)), security(("managementSession" = [])))]
async fn update_resource(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ResourcePath {
        tenant_id,
        realm_id,
        resource_id,
    }): Path<ResourcePath>,
    Json(input): Json<UpdateResource>,
) -> Result<(HeaderMap, Json<ResourceView>), KernelError> {
    let name = validate_name(&input.name)?;
    validate_audience(&input.audience)?;
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceManage,
    )
    .await?;
    let changed=sqlx::query("UPDATE resource_servers SET name=$3,audience=$4,require_dpop=$5,status=$6,config_revision=config_revision+1,updated_at=NOW() WHERE realm_id=$1 AND id=$2 AND config_revision=$7")
        .bind(&realm_id)
        .bind(&resource_id)
        .bind(name)
        .bind(&input.audience)
        .bind(input.require_dpop)
        .bind(serde_json::to_value(input.status).unwrap().as_str().unwrap())
        .bind(input.expected_revision)
        .execute(&mut *tx)
        .await
        .map_err(|error| KernelError::from_write(error, "resource audience already exists"))?;
    if changed.rows_affected() == 0 {
        return Err(KernelError::revision_conflict(
            "the resource server changed since it was read",
            input.expected_revision,
        ));
    }
    let row: ResourceRow = sqlx::query_as(
        "SELECT id,name,audience,status,require_dpop,config_revision,slug FROM resource_servers WHERE realm_id=$1 AND id=$2",
    )
    .bind(&realm_id)
    .bind(&resource_id)
    .fetch_one(&mut *tx)
    .await?;
    let scopes = resource_scopes(&mut tx, &realm_id, &resource_id).await?;
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(ResourceView {
            id: row.0,
            name: row.1,
            audience: row.2,
            status: row.3,
            require_dpop: row.4,
            config_revision: row.5,
            slug: row.6,
            scopes,
        }),
    ))
}
#[utoipa::path(delete, path = "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("resource_id" = String, Path)), responses((status = 204, description = "Success")), security(("managementSession" = [])))]
async fn delete_resource(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ResourcePath {
        tenant_id,
        realm_id,
        resource_id,
    }): Path<ResourcePath>,
) -> Result<StatusCode, KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceManage,
    )
    .await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM resource_servers WHERE realm_id=$1 AND id=$2)",
    )
    .bind(&realm_id)
    .bind(&resource_id)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        return Err(KernelError::not_found("resource server"));
    }
    let has_scopes: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM scopes WHERE realm_id=$1 AND resource_server_id=$2)",
    )
    .bind(&realm_id)
    .bind(&resource_id)
    .fetch_one(&mut *tx)
    .await?;
    if has_scopes {
        return Err(KernelError::conflict(
            "remove every scope before deleting this resource server",
        ));
    }
    sqlx::query("DELETE FROM resource_servers WHERE realm_id=$1 AND id=$2")
        .bind(&realm_id)
        .bind(&resource_id)
        .execute(&mut *tx)
        .await?;
    crate::plane_audit::append(
        &mut tx,
        crate::plane_audit::AuditActor::management(&context, tenant_id.as_deref()),
        crate::plane_audit::AuditEvent::new(
            "resource_server.deleted",
            crate::plane_audit::AuditTarget::new("resource_server", &resource_id)
                .in_realm(&realm_id),
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Generates an ES256 key only through the configured local-development backend. Production has
/// no permissive fallback: a missing/unsupported backend is a configuration error, not a weaker
/// key or a key written to application logs. The previous active key becomes retiring and remains
/// publishable through its bounded verify window.
#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/signing-keys", operation_id = "realm_rotate_signing_key", tag = "Realm Signing Keys",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),
    responses(
        (status = 201, description = "Activated public signing-key metadata", body = SigningKeyView),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Realm unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 503, description = "Signing backend configuration required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security(("managementSession" = []))
)]
async fn rotate_signing_key(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
) -> Result<(StatusCode, HeaderMap, Json<SigningKeyView>), KernelError> {
    let backend = state.key_backend().ok_or_else(|| {
        KernelError::configuration("signing-key activation requires a configured signing backend")
    })?;
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::KeysRotate,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let key_id = new_id("key");
    let kid = format!(
        "{}-{}",
        &realm_id[realm_id.len().saturating_sub(8)..],
        &key_id[key_id.len().saturating_sub(8)..]
    );
    // Serialize activation and forbid reusing a configured remote key in another Realm.
    sqlx::query("SELECT pg_advisory_xact_lock(6636001)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
        .bind(&realm_id)
        .execute(&mut *tx)
        .await?;
    let used: Vec<String> =
        sqlx::query_scalar("SELECT backend_ref FROM signing_keys WHERE backend_kind='aws_kms'")
            .fetch_all(&mut *tx)
            .await?;
    let generated = backend.generate_es256(&kid, &used).await?;
    let remote = generated.backend_ref.starts_with("arn:");
    sqlx::query(
        "UPDATE signing_keys SET status='retiring', sign_until=NOW(), verify_until=GREATEST(NOW()+INTERVAL '24 hours',COALESCE((SELECT max(i.access_token_expires_at) FROM issued_tokens i WHERE i.signing_key_id=signing_keys.id),NOW()))
         WHERE realm_id=$1 AND status='active'",
    ).bind(&realm_id).execute(&mut *tx).await?;
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO signing_keys(id,realm_id,kid,algorithm,status,public_jwk,encrypted_private_key,encryption_nonce,backend_ref,not_before,backend_kind)
         VALUES($1,$2,$3,'ES256','active',$4,$5,$6,$7,NOW(),$8) RETURNING created_at",
    ).bind(&key_id).bind(&realm_id).bind(&kid).bind(generated.public_jwk).bind((!remote).then_some(generated.encrypted_private_key)).bind((!remote).then_some(generated.encryption_nonce.to_vec())).bind(generated.backend_ref).bind(if remote{"aws_kms"}else{"local_dev"}).fetch_one(&mut *tx).await?;
    sqlx::query(
        "UPDATE realms SET key_set_revision=key_set_revision+1, updated_at=NOW() WHERE id=$1",
    )
    .bind(&realm_id)
    .execute(&mut *tx)
    .await?;
    crate::plane_audit::append(
        &mut tx,
        crate::plane_audit::AuditActor::management(&context, tenant_id.as_deref()),
        crate::plane_audit::AuditEvent::new(
            "signing_key.activated",
            crate::plane_audit::AuditTarget::new("signing_key", &key_id).in_realm(&realm_id),
        ),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(SigningKeyView {
            id: key_id,
            kid,
            status: "active".into(),
            created_at: created_at.to_rfc3339(),
        }),
    ))
}
#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes", operation_id = "realm_oauth_admin_create_scope", tag = "realm_oauth_admin",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("resource_id" = String, Path)),
    request_body = CreateScope,
    responses(
        (status = 201, description = "Success", body = OAuthCreatedId),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn create_scope(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ResourcePath {
        tenant_id,
        realm_id,
        resource_id,
    }): Path<ResourcePath>,
    Json(input): Json<CreateScope>,
) -> Result<(StatusCode, HeaderMap, Json<serde_json::Value>), KernelError> {
    validate_scope_name(&input.name)?;
    let description = validate_name(&input.description)?;
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceManage,
    )
    .await?;
    let id = new_id("scp");
    let inserted=sqlx::query("INSERT INTO scopes(id,realm_id,resource_server_id,name,description) SELECT $1,$2,id,$3,$4 FROM resource_servers WHERE realm_id=$2 AND id=$5").bind(&id).bind(&realm_id).bind(input.name).bind(description).bind(&resource_id).execute(&mut *tx).await?;
    if inserted.rows_affected() == 0 {
        return Err(KernelError::not_found("resource server"));
    }
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(serde_json::json!({"id":id})),
    ))
}
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct UpdateScope {
    description: String,
}
#[utoipa::path(patch, path = "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("resource_id" = String, Path), ("scope_id" = String, Path)), request_body = UpdateScope, responses((status = 200, description = "Success", body = ScopeView)), security(("managementSession" = [])))]
async fn update_scope(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ResourceScopePath {
        tenant_id,
        realm_id,
        resource_id,
        scope_id,
    }): Path<ResourceScopePath>,
    Json(input): Json<UpdateScope>,
) -> Result<(HeaderMap, Json<ScopeView>), KernelError> {
    let description = validate_name(&input.description)?;
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceManage,
    )
    .await?;
    let changed = sqlx::query(
        "UPDATE scopes SET description=$4 WHERE realm_id=$1 AND resource_server_id=$2 AND id=$3",
    )
    .bind(&realm_id)
    .bind(&resource_id)
    .bind(&scope_id)
    .bind(&description)
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        KernelError::from_write(
            error,
            "a scope with that name already exists on this resource server",
        )
    })?;
    if changed.rows_affected() == 0 {
        return Err(KernelError::not_found("scope"));
    }
    let item = sqlx::query_as::<_, ScopeView>("SELECT id,name,description,(SELECT r.slug || ':' || scopes.name FROM resource_servers r WHERE r.realm_id=scopes.realm_id AND r.id=scopes.resource_server_id) AS qualified_name FROM scopes WHERE realm_id=$1 AND resource_server_id=$2 AND id=$3")
        .bind(&realm_id).bind(&resource_id).bind(&scope_id).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}
#[utoipa::path(delete, path = "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("resource_id" = String, Path), ("scope_id" = String, Path)), responses((status = 204, description = "Success")), security(("managementSession" = [])))]
async fn delete_scope(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ResourceScopePath {
        tenant_id,
        realm_id,
        resource_id,
        scope_id,
    }): Path<ResourceScopePath>,
) -> Result<StatusCode, KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceManage,
    )
    .await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM scopes WHERE realm_id=$1 AND resource_server_id=$2 AND id=$3)",
    )
    .bind(&realm_id)
    .bind(&resource_id)
    .bind(&scope_id)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        return Err(KernelError::not_found("scope"));
    }
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM client_scope_mappings WHERE realm_id=$1 AND scope_id=$2) OR EXISTS(SELECT 1 FROM realm_role_scope_mappings WHERE realm_id=$1 AND scope_id=$2)",
    )
    .bind(&realm_id)
    .bind(&scope_id)
    .fetch_one(&mut *tx)
    .await?;
    if allowed {
        return Err(KernelError::conflict(
            "remove this scope from every Client and Role before deleting it",
        ));
    }
    sqlx::query("DELETE FROM scopes WHERE realm_id=$1 AND resource_server_id=$2 AND id=$3")
        .bind(&realm_id)
        .bind(&resource_id)
        .bind(&scope_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}", operation_id = "realm_oauth_admin_allow_scope", tag = "realm_oauth_admin",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path), ("scope_id" = String, Path)),
    responses(
        (status = 201, description = "Success"),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn allow_scope(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ScopePath {
        tenant_id,
        realm_id,
        client_id,
        scope_id,
    }): Path<ScopePath>,
) -> Result<(StatusCode, HeaderMap), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    let done=sqlx::query("INSERT INTO client_scope_mappings(id,realm_id,client_id,scope_id) SELECT $1,$2,c.id,s.id FROM oauth_clients c JOIN scopes s ON s.realm_id=c.realm_id WHERE c.realm_id=$2 AND c.id=$3 AND s.id=$4 ON CONFLICT DO NOTHING").bind(new_id("csm")).bind(&realm_id).bind(&client_id).bind(&scope_id).execute(&mut *tx).await?;
    if done.rows_affected() == 0 {
        let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2) AND EXISTS(SELECT 1 FROM scopes WHERE realm_id=$1 AND id=$3)").bind(&realm_id).bind(&client_id).bind(&scope_id).fetch_one(&mut *tx).await?;
        if !exists {
            return Err(KernelError::not_found("client or scope"));
        }
    }
    tx.commit().await?;
    Ok((StatusCode::CREATED, no_store_headers()))
}
#[utoipa::path(
    delete, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}", operation_id = "realm_oauth_admin_revoke_scope", tag = "realm_oauth_admin",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path), ("scope_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = ClientView),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn revoke_scope(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ScopePath {
        tenant_id,
        realm_id,
        client_id,
        scope_id,
    }): Path<ScopePath>,
) -> Result<(HeaderMap, Json<ClientView>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    let client_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2)",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .fetch_one(&mut *tx)
    .await?;
    if !client_exists {
        return Err(KernelError::not_found("client"));
    }
    sqlx::query(
        "DELETE FROM client_scope_mappings WHERE realm_id=$1 AND client_id=$2 AND scope_id=$3",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&scope_id)
    .execute(&mut *tx)
    .await?;
    let row=sqlx::query_as("SELECT id,name,application_type,client_type,token_endpoint_auth_method,grant_types,require_pkce,require_dpop,status,config_revision FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2").bind(&realm_id).bind(&client_id).fetch_one(&mut *tx).await?;
    let view = client_view(&mut tx, &realm_id, row).await?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(view)))
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct SecurityUpdate {
    expected_revision: i64,
    security: RealmSecurityConfig,
}
#[utoipa::path(patch, path = "/tenants/{tenant_id}/realms/{realm_id}/security", params(("tenant_id" = String, Path), ("realm_id" = String, Path)), request_body = SecurityUpdate, responses((status = 200, description = "Success", body = RealmSecurityConfig)), security(("managementSession" = [])))]
async fn update_security(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Json(input): Json<SecurityUpdate>,
) -> Result<(HeaderMap, Json<RealmSecurityConfig>), KernelError> {
    validate_security_config(&input.security)?;
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RealmManage,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let result=sqlx::query("UPDATE realms SET security_config=$2,config_revision=config_revision+1,updated_at=NOW() WHERE id=$1 AND config_revision=$3").bind(&realm_id).bind(serde_json::to_value(&input.security).map_err(|_|KernelError::Internal)?).bind(input.expected_revision).execute(&mut *tx).await?;
    if result.rows_affected() == 0 {
        return Err(KernelError::revision_conflict(
            "the realm changed since it was read",
            input.expected_revision,
        ));
    }
    tx.commit().await?;
    Ok((no_store_headers(), Json(input.security)))
}

#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/onboarding", operation_id = "realm_oauth_admin_onboarding", tag = "realm_oauth_admin",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = RealmOnboardingSummary),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Revision or uniqueness conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security(("managementSession" = []))
)]
async fn onboarding(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
) -> Result<(HeaderMap, Json<RealmOnboardingSummary>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RealmRead,
    )
    .await?;
    realm_exists(&mut tx, tenant_id.as_deref(), &realm_id).await?;
    let (id, slug, name, status, security_value, revision): (
        String,
        String,
        String,
        String,
        serde_json::Value,
        i64,
    ) = sqlx::query_as(
        "SELECT id,slug,name,status,security_config,config_revision FROM realms WHERE id=$1",
    )
    .bind(&realm_id)
    .fetch_one(&mut *tx)
    .await?;
    let issuer = state.security().realm_issuer(&slug);
    let security: RealmSecurityConfig =
        serde_json::from_value(security_value).map_err(|_| KernelError::Internal)?;
    let key_count = crate::signing::usable_key_count(&mut *tx, &state, &realm_id).await?;
    let user_count:i64=sqlx::query_scalar("SELECT count(*) FROM realm_users u WHERE u.realm_id=$1 AND u.status='active' AND realm_user_has_login_method(u.realm_id,u.id,NOW())").bind(&realm_id).fetch_one(&mut *tx).await?;
    let client_rows: Vec<OnboardingClientRow> = sqlx::query_as("SELECT c.id,c.name,c.application_type,c.status,c.config_revision,(SELECT count(*) FROM client_redirect_uris u WHERE u.realm_id=c.realm_id AND u.client_id=c.id) AS callback_count,(SELECT count(*) FROM client_credentials d WHERE d.realm_id=c.realm_id AND d.client_id=c.id AND d.status='active' AND d.revoked_at IS NULL AND (d.expires_at IS NULL OR d.expires_at>NOW())) AS credential_count,(SELECT count(*) FROM client_scope_mappings m WHERE m.realm_id=c.realm_id AND m.client_id=c.id) AS allowed_scope_count FROM oauth_clients c WHERE c.deleted_at IS NULL AND c.realm_id=$1 ORDER BY c.name LIMIT 50").bind(&realm_id).fetch_all(&mut *tx).await?;
    let clients = client_rows
        .into_iter()
        .map(|row| {
            Ok(OAuthClientOnboardingSummary {
                id: row.id,
                name: row.name,
                application_type: app_type(&row.application_type)?,
                status: lifecycle(&row.status)?,
                config_revision: row.config_revision,
                callback_count: row.callback_count as u32,
                credential_count: row.credential_count as u32,
                allowed_scope_count: row.allowed_scope_count as u32,
            })
        })
        .collect::<Result<Vec<_>, KernelError>>()?;
    let scope_rows:Vec<(String,String,String,String)>=sqlx::query_as("SELECT r.id,r.audience,s.id,r.slug || ':' || s.name FROM scopes s JOIN resource_servers r ON r.realm_id=s.realm_id AND r.id=s.resource_server_id WHERE s.realm_id=$1 AND r.status='active' AND r.slug IS NOT NULL ORDER BY r.audience,s.name LIMIT 100").bind(&realm_id).fetch_all(&mut *tx).await?;
    let scopes = scope_rows
        .into_iter()
        .map(
            |(resource_server_id, audience, scope_id, scope)| RealmResourceScopeSummary {
                resource_server_id,
                audience,
                scope_id,
                scope,
            },
        )
        .collect::<Vec<_>>();
    let ready =
        key_count > 0 && crate::discovery::protocol_issuance_ready(&mut *tx, &realm_id).await?;
    let endpoints = endpoint_list(&issuer, &state.security().realm_discovery_url(&slug), ready);
    // Resolve each action independently. A Realm reader can see the live readiness state without
    // being offered mutations they cannot perform; this uses the same Realm-scoped authority
    // path as the mutations themselves in both deployment modes.
    let can_rotate_keys = authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::KeysRotate,
    )
    .await
    .is_ok();
    let can_manage_resources = authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ResourceManage,
    )
    .await
    .is_ok();
    let can_manage_clients = authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await
    .is_ok();
    let can_manage_users = authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::UserManage,
    )
    .await
    .is_ok();
    let has_interactive_client = clients.iter().any(|client| {
        client.status == LifecycleStatus::Active
            && client.application_type != OAuthApplicationType::MachineToMachine
    });
    let has_client_scope = clients
        .iter()
        .any(|client| client.status == LifecycleStatus::Active && client.allowed_scope_count > 0);
    let interactive_callback_ready = clients.iter().any(|client| {
        client.status == LifecycleStatus::Active
            && client.application_type != OAuthApplicationType::MachineToMachine
            && client.callback_count > 0
            && client.allowed_scope_count > 0
    });
    let machine_ready = clients.iter().any(|client| {
        client.status == LifecycleStatus::Active
            && client.application_type == OAuthApplicationType::MachineToMachine
            && client.credential_count > 0
            && client.allowed_scope_count > 0
            && key_count > 0
    });
    let interactive_ready =
        has_interactive_client && interactive_callback_ready && key_count > 0 && user_count > 0;
    let mut checklist = vec![
        item(
            "signing_key",
            key_count > 0,
            "Activate a signing key",
            can_rotate_keys,
            "keys",
        ),
        item(
            "resource_scope",
            !scopes.is_empty(),
            "Create a protected resource and scope",
            can_manage_resources,
            "resources",
        ),
        item(
            "client",
            !clients.is_empty(),
            "Create an OAuth client",
            can_manage_clients,
            "clients",
        ),
        item(
            "client_scope",
            has_client_scope,
            "Allow a resource scope for an OAuth client",
            can_manage_clients,
            "clients",
        ),
        item_or_na(
            "client_callback",
            has_interactive_client,
            interactive_callback_ready,
            "Configure an exact callback URI for an interactive Client",
            can_manage_clients,
            "clients",
        ),
        item(
            "test_user",
            !has_interactive_client || user_count > 0,
            "Provision or create a distinct Realm User",
            can_manage_users,
            "users",
        ),
    ];
    checklist.push(item_or_na(
        "interactive_ready",
        has_interactive_client,
        interactive_ready,
        "Complete an interactive authorization-code setup",
        can_manage_clients && can_manage_users && can_rotate_keys,
        "clients",
    ));
    checklist.push(item_or_na(
        "machine_ready",
        clients
            .iter()
            .any(|client| client.application_type == OAuthApplicationType::MachineToMachine),
        machine_ready,
        "Complete a machine client-credentials setup",
        can_manage_clients && can_manage_resources && can_rotate_keys,
        "clients",
    ));
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(RealmOnboardingSummary {
            realm: RealmOnboardingRealm {
                id,
                slug,
                name,
                issuer,
                status: lifecycle(&status)?,
                security,
                revision,
            },
            endpoints,
            checklist,
            clients,
            resource_scopes: scopes,
            active_signing_key_count: key_count as u32,
            usable_realm_user_count: user_count as u32,
        }),
    ))
}
fn item(
    code: &str,
    complete: bool,
    explanation: &str,
    allowed: bool,
    action: &str,
) -> RealmOnboardingItem {
    RealmOnboardingItem {
        code: code.into(),
        state: if complete {
            RealmOnboardingState::Complete
        } else if allowed {
            RealmOnboardingState::Incomplete
        } else {
            RealmOnboardingState::Blocked
        },
        explanation: explanation.into(),
        action: (!complete && allowed).then(|| action.into()),
    }
}
fn item_or_na(
    code: &str,
    applicable: bool,
    complete: bool,
    explanation: &str,
    allowed: bool,
    action: &str,
) -> RealmOnboardingItem {
    if !applicable {
        return RealmOnboardingItem {
            code: code.into(),
            state: RealmOnboardingState::NotApplicable,
            explanation: explanation.into(),
            action: None,
        };
    }
    item(code, complete, explanation, allowed, action)
}
fn endpoint_list(issuer: &str, discovery_url: &str, ready: bool) -> Vec<RealmProtocolEndpoint> {
    let base = issuer.trim_end_matches('/');
    [
        ("issuer", Some(base.to_owned()), true),
        ("discovery", Some(discovery_url.to_owned()), true),
        (
            "authorization",
            ready.then(|| format!("{base}/oauth/authorize")),
            ready,
        ),
        ("token", ready.then(|| format!("{base}/oauth/token")), ready),
        ("jwks", Some(format!("{base}/jwks.json")), true),
        (
            "revocation",
            ready.then(|| format!("{base}/oauth/revoke")),
            ready,
        ),
        (
            "introspection",
            ready.then(|| format!("{base}/oauth/introspect")),
            ready,
        ),
        (
            "userinfo",
            ready.then(|| format!("{base}/oidc/userinfo")),
            ready,
        ),
    ]
    .into_iter()
    .map(|(code, url, available)| RealmProtocolEndpoint {
        code: code.into(),
        url,
        available,
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::Body,
        http::{Method, Request, Response, StatusCode},
    };
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tower::ServiceExt;
    use url::Url;

    use crate::{
        AppState,
        communication::TestCommunication,
        config::{DeploymentMode, SecurityConfig},
        management_identity::tests::{decode, signup},
    };

    fn app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        crate::app(
            AppState::from_config(pool, SecurityConfig::for_tests("test"))
                .with_communication(communication),
        )
    }

    fn standalone_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let mut config = SecurityConfig::for_tests("test");
        config.deployment_mode = DeploymentMode::Standalone;
        config.standalone_realm_slug = Some("client-admin".into());
        crate::app(AppState::from_config(pool, config).with_communication(communication))
    }

    fn app_without_key_backend(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let mut config = SecurityConfig::for_tests("test");
        config.development_key_encryption_key = None;
        crate::app(AppState::from_config(pool, config).with_communication(communication))
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        session: Option<&str>,
        body: Option<Value>,
    ) -> Response<Body> {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(session) = session {
            request = request.header("cookie", format!("auth360_management_session={session}"));
        }
        let body = match body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&body).unwrap())
            }
            None => Body::empty(),
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn realm(
        app: &Router,
        communication: &TestCommunication,
        slug: &str,
    ) -> (String, String, String) {
        let verified = signup(app, communication, &format!("{slug}@example.test")).await;
        let session = verified["session_handle"].as_str().unwrap().to_owned();
        let tenant = verified["tenant_id"].as_str().unwrap().to_owned();
        let created: Value = decode(
            send(
                app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                Some(&session),
                Some(json!({
                    "slug": slug,
                    "name": slug
                })),
            )
            .await,
        )
        .await;
        (session, tenant, created["id"].as_str().unwrap().to_owned())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn deletion_retires_client_and_cannot_be_reversed(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "delete-client").await;
        let base = format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients");
        let created: Value = decode(send(&app, Method::POST, &base, Some(&session),
            Some(json!({"name":"Delete me","application_type":"single_page_web","callback_uri":"https://example.test/callback"}))).await).await;
        let id = created["id"].as_str().unwrap();
        let path = format!("{base}/{id}");
        assert_eq!(
            send(&app, Method::DELETE, &path, None, None).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(&app, Method::DELETE, &path, Some(&session), None)
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&app, Method::GET, &path, Some(&session), None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(&app, Method::DELETE, &path, Some(&session), None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert!(
            sqlx::query("UPDATE oauth_clients SET status='active' WHERE id=$1")
                .bind(id)
                .execute(&pool)
                .await
                .is_err()
        );
        let retained: i64 =
            sqlx::query_scalar("SELECT count(*) FROM client_redirect_uris WHERE client_id=$1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(retained, 1);
        let listed: Value =
            decode(send(&app, Method::GET, &base, Some(&session), None).await).await;
        assert!(listed.as_array().unwrap().iter().all(|row| row["id"] != id));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn qualified_scope_pages_preserve_parent_boundaries_and_retire_permissions(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let router = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&router, &communication, "client-admin").await;
        let base = format!("/tenants/{tenant}/realms/{realm_id}");
        let mut resources = Vec::new();
        for index in 0..2 {
            let created: Value = decode(send(&router, Method::POST, &format!("{base}/resources"), Some(&session), Some(json!({ "name": format!("Resource {index}"), "slug": format!("api-{}",uuid::Uuid::new_v4().simple()), "audience": format!("https://resource-{index}.example.test"), "require_dpop": false }))).await).await;
            resources.push(created["id"].as_str().unwrap().to_owned());
        }
        let mut scope_ids = Vec::new();
        for index in 0..30 {
            let created: Value = decode(send(&router, Method::POST, &format!("{base}/resources/{}/scopes", resources[0]), Some(&session), Some(json!({ "name": format!("orders:read_{index:02}"), "description": format!("Scope {index}") }))).await).await;
            scope_ids.push(created["id"].as_str().unwrap().to_owned());
            assert_eq!(send(&router, Method::POST, &format!("{base}/permissions"), Some(&session), Some(json!({ "code": format!("orders:read_{index:02}"), "description": format!("Permission {index}") }))).await.status(), StatusCode::NOT_FOUND);
        }
        let summary: Value = decode(
            send(
                &router,
                Method::GET,
                &format!("{base}/resources/{}/summary", resources[0]),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(summary["scope_count"], 30);
        assert!(summary.get("scopes").is_none());
        let page: Value = decode(
            send(
                &router,
                Method::GET,
                &format!(
                    "{base}/resources/{}/scopes/directory?limit=25",
                    resources[0]
                ),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(page["items"].as_array().unwrap().len(), 25);
        let cursor = page["next_cursor"].as_str().unwrap();
        let second: Value = decode(
            send(
                &router,
                Method::GET,
                &format!(
                    "{base}/resources/{}/scopes/directory?cursor={cursor}",
                    resources[0]
                ),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(second["items"].as_array().unwrap().len(), 5);
        assert_eq!(second["items"][0]["id"], scope_ids[25]);
        assert_eq!(
            send(
                &router,
                Method::GET,
                &format!(
                    "{base}/resources/{}/scopes/directory?cursor={cursor}",
                    resources[1]
                ),
                Some(&session),
                None
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(
                &router,
                Method::GET,
                &format!("{base}/resources/{}/scopes/{}", resources[1], scope_ids[0]),
                Some(&session),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        let filtered: Value = decode(
            send(
                &router,
                Method::GET,
                &format!(
                    "{base}/resources/{}/scopes/directory?q=READ_2&sort=name_desc",
                    resources[0]
                ),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(filtered["items"][0]["name"], "orders:read_29");
        assert_eq!(
            send(
                &router,
                Method::GET,
                &format!("{base}/permissions/directory"),
                Some(&session),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        let client: Value = decode(
            send(
                &router,
                Method::POST,
                &format!("{base}/oauth-clients"),
                Some(&session),
                Some(json!({ "name": "Scope consumer", "application_type": "machine_to_machine" })),
            )
            .await,
        )
        .await;
        let client_id = client["id"].as_str().unwrap();
        assert!(
            send(
                &router,
                Method::POST,
                &format!("{base}/oauth-clients/{client_id}/scopes/{}", scope_ids[0]),
                Some(&session),
                None
            )
            .await
            .status()
            .is_success()
        );
        assert_eq!(
            send(
                &router,
                Method::DELETE,
                &format!("{base}/resources/{}/scopes/{}", resources[0], scope_ids[0]),
                Some(&session),
                None
            )
            .await
            .status(),
            StatusCode::CONFLICT
        );
        let (foreign_session, foreign_tenant, foreign_realm) =
            realm(&router, &communication, "foreign-permission").await;
        assert_eq!(
            send(
                &router,
                Method::GET,
                &format!("{base}/permissions/orders%3Aread_00"),
                Some(&foreign_session),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(
                &router,
                Method::GET,
                &format!(
                    "/tenants/{foreign_tenant}/realms/{foreign_realm}/resources/{}/summary",
                    resources[0]
                ),
                Some(&foreign_session),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        let user: String = sqlx::query_scalar("SELECT user_id FROM user_identifiers WHERE normalized_value='client-admin@example.test'").fetch_one(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_role_mappings(id,user_id,role_id,platform_scoped,realm_id) VALUES('urm_scope_standalone',$1,'rol_builtin_realm_administrator',FALSE,$2)").bind(user).bind(&realm_id).execute(&pool).await.unwrap();
        let standalone = standalone_app(pool, communication);
        let direct: Value = decode(
            send(
                &standalone,
                Method::GET,
                &format!(
                    "/realm/{realm_id}/resources/{}/scopes/{}",
                    resources[0], scope_ids[0]
                ),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(direct["name"], "orders:read_00");
        assert_eq!(
            send(
                &standalone,
                Method::GET,
                &format!("/realm/{realm_id}/permissions/orders%3Aread_00"),
                Some(&session),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn directories_page_stably_filter_and_reject_foreign_context(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let router = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&router, &communication, "client-admin").await;
        let base = format!("/tenants/{tenant}/realms/{realm_id}");
        let mut resource_ids = Vec::new();
        for index in 0..103 {
            let created: Value = decode(send(&router, Method::POST, &format!("{base}/resources"), Some(&session), Some(json!({"name": format!("API {index:03}"), "slug": format!("api-{}",uuid::Uuid::new_v4().simple()), "audience": format!("https://api-{index}.example.test"), "require_dpop": false}))).await).await;
            resource_ids.push(created["id"].as_str().unwrap().to_owned());
        }
        for name in ["Same", "Same", "Zebra"] {
            let response = send(
                &router,
                Method::POST,
                &format!("{base}/oauth-clients"),
                Some(&session),
                Some(json!({"name": name,"application_type":"machine_to_machine"})),
            )
            .await;
            assert_eq!(response.status(), StatusCode::CREATED);
        }
        let mut seen = Vec::new();
        let mut uri = format!("{base}/resources/directory?limit=25");
        loop {
            let response = send(&router, Method::GET, &uri, Some(&session), None).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["cache-control"], "no-store");
            let page: Value = decode(response).await;
            seen.extend(
                page["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["id"].as_str().unwrap().to_owned()),
            );
            if let Some(cursor) = page["next_cursor"].as_str() {
                uri = format!("{base}/resources/directory?limit=25&cursor={cursor}");
            } else {
                break;
            }
        }
        assert_eq!(seen, resource_ids);
        let detail: Value = decode(
            send(
                &router,
                Method::GET,
                &format!("{base}/resources/{}", resource_ids[102]),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(detail["name"], "API 102");
        let filtered: Value = decode(
            send(
                &router,
                Method::GET,
                &format!("{base}/resources/directory?q=API%2010&sort=name_desc&status=active"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(filtered["items"].as_array().unwrap().len(), 3);
        assert_eq!(filtered["items"][0]["name"], "API 102");
        let first: Value = decode(
            send(
                &router,
                Method::GET,
                &format!("{base}/oauth-clients/directory?limit=1"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        let cursor = first["next_cursor"].as_str().unwrap();
        let second: Value = decode(
            send(
                &router,
                Method::GET,
                &format!("{base}/oauth-clients/directory?limit=1&cursor={cursor}"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(first["items"][0]["name"], second["items"][0]["name"]);
        assert_ne!(first["items"][0]["id"], second["items"][0]["id"]);
        for query in [
            format!("{base}/resources/directory?cursor={cursor}"),
            format!("{base}/oauth-clients/directory?cursor={cursor}&q=changed"),
            format!("{base}/resources/directory?limit=101"),
        ] {
            assert_eq!(
                send(&router, Method::GET, &query, Some(&session), None)
                    .await
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        let (foreign_session, foreign_tenant, foreign_realm) =
            realm(&router, &communication, "directory-foreign").await;
        assert_eq!(
            send(
                &router,
                Method::GET,
                &format!("{base}/resources/directory"),
                Some(&foreign_session),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(
                &router,
                Method::GET,
                &format!(
                    "/tenants/{foreign_tenant}/realms/{foreign_realm}/resources/{}",
                    resource_ids[0]
                ),
                Some(&foreign_session),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        let user: String = sqlx::query_scalar("SELECT user_id FROM user_identifiers WHERE normalized_value='client-admin@example.test'").fetch_one(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_role_mappings(id,user_id,role_id,platform_scoped,realm_id) VALUES('urm_directory_standalone',$1,'rol_builtin_realm_administrator',FALSE,$2)").bind(user).bind(&realm_id).execute(&pool).await.unwrap();
        let standalone = standalone_app(pool, communication);
        let page: Value = decode(
            send(
                &standalone,
                Method::GET,
                &format!("/realm/{realm_id}/resources/directory?limit=1"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(page["items"][0]["id"], resource_ids[0]);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn client_management_is_revision_safe_scoped_and_never_persists_the_one_time_secret(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "client-admin").await;

        let created: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients"),
                Some(&session),
                Some(json!({
                    "name": "Service",
                    "application_type": "machine_to_machine"
                })),
            )
            .await,
        )
        .await;
        let client_id = created["id"].as_str().unwrap();
        assert_eq!(created["grant_types"], json!(["client_credentials"]));
        assert_eq!(created["config_revision"], 1);
        assert!(created.get("secret").is_none());

        let interactive: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients"),
                Some(&session),
                Some(json!({
                    "name": "Browser app",
                    "application_type": "single_page_web",
                    "callback_uri": "https://browser.example.test/callback?next=one"
                })),
            )
            .await,
        )
        .await;
        assert_eq!(
            interactive["callbacks"][0]["redirect_uri"],
            json!("https://browser.example.test/callback?next=one"),
            "the exact submitted callback is retained without normalization"
        );

        let credential: Value = decode(
            send(
                &app,
                Method::POST,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/credentials"
                ),
                Some(&session),
                Some(json!({ "expires_at": null })),
            )
            .await,
        )
        .await;
        let secret = credential["secret"].as_str().unwrap();
        assert!(secret.starts_with("crd_"));
        let stored: Vec<u8> =
            sqlx::query_scalar("SELECT secret_verifier FROM client_credentials WHERE id=$1")
                .bind(credential["id"].as_str().unwrap())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored.len(), 32);
        assert_ne!(stored, secret.as_bytes());

        let callback = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/redirect-uris"),
            Some(&session),
            Some(json!({ "redirect_uri": "https://service.example.test/callback" })),
        )
        .await;
        assert_eq!(callback.status(), StatusCode::NOT_FOUND);

        let updated: Value = decode(
            send(
                &app,
                Method::PATCH,
                &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}"),
                Some(&session),
                Some(json!({
                    "expected_revision": 1,
                    "name": "Service v2",
                    "status": "active",
                    "application_type": "machine_to_machine",
                    "client_type": "confidential",
                    "token_endpoint_auth_method": "client_secret_basic",
                    "grant_types": ["client_credentials"],
                    "require_pkce": true,
                    "require_dpop": false
                })),
            )
            .await,
        )
        .await;
        assert_eq!(updated["config_revision"], 2);

        let stale = send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}"),
            Some(&session),
            Some(json!({
                "expected_revision": 1,
                "name": "Stale",
                "status": "active",
                "application_type": "machine_to_machine",
                "client_type": "confidential",
                "token_endpoint_auth_method": "client_secret_basic",
                "grant_types": ["client_credentials"],
                "require_pkce": true,
                "require_dpop": false
            })),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);

        let (_other_session, other_tenant, other_realm) =
            realm(&app, &communication, "other").await;
        let foreign = send(
            &app,
            Method::POST,
            &format!(
                "/tenants/{other_tenant}/realms/{other_realm}/oauth-clients/{client_id}/credentials"
            ),
            Some(&session),
            Some(json!({ "expires_at": null })),
        )
        .await;
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

        let user_id: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='client-admin@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO user_role_mappings(id,user_id,role_id,platform_scoped,realm_id)
             VALUES('urm_oauth_standalone',$1,'rol_builtin_realm_administrator',FALSE,$2)",
        )
        .bind(user_id)
        .bind(&realm_id)
        .execute(&pool)
        .await
        .unwrap();
        let standalone = standalone_app(pool, communication);
        let standalone_created = send(
            &standalone,
            Method::POST,
            &format!("/realm/{realm_id}/oauth-clients"),
            Some(&session),
            Some(json!({
                "name": "Standalone browser",
                "application_type": "native",
                "callback_uri": "http://127.0.0.1:8080/callback"
            })),
        )
        .await;
        assert_eq!(standalone_created.status(), StatusCode::CREATED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn client_and_resource_lifecycle_operations_are_guarded_and_realm_bound(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "lifecycle").await;

        let resource: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/resources"),
                Some(&session),
                Some(json!({
                    "name": "Lifecycle API",
                    "slug": format!("api-{}",uuid::Uuid::new_v4().simple()), "audience": "https://api.lifecycle.test",
                    "require_dpop": false
                })),
            )
            .await,
        )
        .await;
        let resource_id = resource["id"].as_str().unwrap().to_owned();
        let scope: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/resources/{resource_id}/scopes"),
                Some(&session),
                Some(json!({ "name": "lifecycle:read", "description": "Read lifecycle" })),
            )
            .await,
        )
        .await;
        let scope_id = scope["id"].as_str().unwrap().to_owned();

        // Renaming a resource server and its scope is revision-safe and takes effect immediately.
        let resource_view: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/realms/{realm_id}/resources"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        let revision = resource_view[0]["config_revision"].as_i64().unwrap();
        let renamed_resource = send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/resources/{resource_id}"),
            Some(&session),
            Some(json!({
                "expected_revision": revision,
                "name": "Lifecycle API v2",
                "audience": "https://api.lifecycle.test",
                "require_dpop": true,
                "status": "active"
            })),
        )
        .await;
        assert_eq!(renamed_resource.status(), StatusCode::OK);
        let stale_resource = send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/resources/{resource_id}"),
            Some(&session),
            Some(json!({
                "expected_revision": revision,
                "name": "Stale",
                "audience": "https://api.lifecycle.test",
                "require_dpop": true,
                "status": "active"
            })),
        )
        .await;
        assert_eq!(stale_resource.status(), StatusCode::CONFLICT);
        let renamed_scope: Value = decode(
            send(
                &app,
                Method::PATCH,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}"
                ),
                Some(&session),
                Some(json!({ "description": "Read lifecycle data" })),
            )
            .await,
        )
        .await;
        assert_eq!(renamed_scope["description"], json!("Read lifecycle data"));

        // A resource server with a live scope, and a scope currently allowed to a client, both
        // refuse deletion rather than silently narrowing a live Client's token audience/scopes.
        let blocked_resource_delete = send(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/realms/{realm_id}/resources/{resource_id}"),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(blocked_resource_delete.status(), StatusCode::CONFLICT);

        let machine: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients"),
                Some(&session),
                Some(json!({ "name": "Lifecycle service", "application_type": "machine_to_machine" })),
            )
            .await,
        )
        .await;
        let client_id = machine["id"].as_str().unwrap().to_owned();

        let grant = send(
            &app,
            Method::POST,
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}"
            ),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(grant.status(), StatusCode::CREATED);
        let with_scope: Value = decode(
            send(
                &app,
                Method::PATCH,
                &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}"),
                Some(&session),
                Some(json!({
                    "expected_revision": 1,
                    "name": "Lifecycle service",
                    "status": "active",
                    "application_type": "machine_to_machine",
                    "client_type": "confidential",
                    "token_endpoint_auth_method": "client_secret_basic",
                    "grant_types": ["client_credentials"],
                    "require_pkce": true,
                    "require_dpop": false
                })),
            )
            .await,
        )
        .await;
        assert_eq!(
            with_scope["allowed_scopes"][0]["scope_id"],
            json!(&scope_id)
        );

        let blocked_scope_delete = send(
            &app,
            Method::DELETE,
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}"
            ),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(blocked_scope_delete.status(), StatusCode::CONFLICT);

        // Revoking the Client-side grant unblocks the scope delete, and the deleted scope then
        // unblocks the resource-server delete.
        let revoke_grant = send(
            &app,
            Method::DELETE,
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}"
            ),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(revoke_grant.status(), StatusCode::OK);
        let after_revoke: Value = decode(revoke_grant).await;
        assert!(
            after_revoke["allowed_scopes"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        let scope_delete = send(
            &app,
            Method::DELETE,
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}"
            ),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(scope_delete.status(), StatusCode::NO_CONTENT);
        let resource_delete = send(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/realms/{realm_id}/resources/{resource_id}"),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(resource_delete.status(), StatusCode::NO_CONTENT);

        // Credential listing never leaks a secret, and a revoked credential cannot be revoked
        // again.
        let credential: Value = decode(
            send(
                &app,
                Method::POST,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/credentials"
                ),
                Some(&session),
                Some(json!({ "expires_at": null })),
            )
            .await,
        )
        .await;
        let credential_id = credential["id"].as_str().unwrap().to_owned();
        let listed: Value = decode(
            send(
                &app,
                Method::GET,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/credentials"
                ),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        let entries = listed.as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["id"], json!(&credential_id));
        assert_eq!(entries[0]["status"], json!("active"));
        assert!(entries[0].get("secret").is_none());
        let listed_json = serde_json::to_string(&listed).unwrap();
        assert!(listed_json.contains(&credential_id));
        assert!(!listed_json.contains(credential["secret"].as_str().unwrap()));

        let revoked: Value = decode(
            send(
                &app,
                Method::POST,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/credentials/{credential_id}/revoke"
                ),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(revoked["status"], json!("disabled"));
        assert!(revoked["revoked_at"].is_string());
        let revoke_again = send(
            &app,
            Method::POST,
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/credentials/{credential_id}/revoke"
            ),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(revoke_again.status(), StatusCode::NOT_FOUND);

        // Removing one callback leaves the client's other callbacks untouched.
        let interactive: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients"),
                Some(&session),
                Some(json!({
                    "name": "Lifecycle browser",
                    "application_type": "single_page_web",
                    "callback_uri": "https://one.lifecycle.test/callback"
                })),
            )
            .await,
        )
        .await;
        let interactive_id = interactive["id"].as_str().unwrap().to_owned();
        send(
            &app,
            Method::POST,
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{interactive_id}/redirect-uris"
            ),
            Some(&session),
            Some(json!({ "redirect_uri": "https://two.lifecycle.test/callback" })),
        )
        .await;
        let first_callback_id = interactive["callbacks"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let after_remove: Value = decode(
            send(
                &app,
                Method::DELETE,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{interactive_id}/redirect-uris/{first_callback_id}"
                ),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        let remaining = after_remove["callbacks"].as_array().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(
            remaining[0]["redirect_uri"],
            json!("https://two.lifecycle.test/callback")
        );

        // Every mutation is Realm-bound: none of them may be aimed at a foreign Tenant/Realm.
        let (_other_session, other_tenant, other_realm) =
            realm(&app, &communication, "lifecycle-other").await;
        for (method, path) in [
            (
                Method::DELETE,
                format!(
                    "/tenants/{other_tenant}/realms/{other_realm}/oauth-clients/{interactive_id}/redirect-uris/{first_callback_id}"
                ),
            ),
            (
                Method::GET,
                format!(
                    "/tenants/{other_tenant}/realms/{other_realm}/oauth-clients/{client_id}/credentials"
                ),
            ),
            (
                Method::POST,
                format!(
                    "/tenants/{other_tenant}/realms/{other_realm}/oauth-clients/{client_id}/credentials/{credential_id}/revoke"
                ),
            ),
            (
                Method::DELETE,
                format!(
                    "/tenants/{other_tenant}/realms/{other_realm}/oauth-clients/{client_id}/scopes/{scope_id}"
                ),
            ),
        ] {
            let response = send(&app, method, &path, Some(&session), None).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "path: {path}");
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn concurrent_public_downgrade_and_credential_creation_never_leave_a_public_client_with_a_credential(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "client-race").await;

        let created: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients"),
                Some(&session),
                Some(json!({
                    "name": "Web app",
                    "application_type": "regular_web",
                    "callback_uri": "https://web.example.test/callback"
                })),
            )
            .await,
        )
        .await;
        let client_id = created["id"].as_str().unwrap().to_owned();

        let client_uri = format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}");
        let credentials_uri = format!("{client_uri}/credentials");
        let downgrade = send(
            &app,
            Method::PATCH,
            &client_uri,
            Some(&session),
            Some(json!({
                "expected_revision": 1,
                "name": "Web app",
                "status": "active",
                "application_type": "regular_web",
                "client_type": "public",
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "require_pkce": true,
                "require_dpop": false
            })),
        );
        let create = send(
            &app,
            Method::POST,
            &credentials_uri,
            Some(&session),
            Some(json!({ "expires_at": null })),
        );
        let (downgrade, create) = tokio::join!(downgrade, create);

        // Whichever operation observed the other's committed state loses: at most one of the
        // two requests can have succeeded.
        assert!(
            downgrade.status().is_success() != create.status().is_success(),
            "exactly one of the concurrent requests must be rejected (downgrade={}, create={})",
            downgrade.status(),
            create.status()
        );

        let invariant_holds: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS(
                SELECT 1 FROM oauth_clients c
                JOIN client_credentials cred ON cred.realm_id=c.realm_id AND cred.client_id=c.id
                WHERE c.id=$1 AND c.client_type='public'
                  AND cred.status='active' AND cred.revoked_at IS NULL
             )",
        )
        .bind(&client_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            invariant_holds,
            "client must never end up public with an active credential"
        );
    }

    /// `onboarding` reads readiness through the same transaction it already holds instead of
    /// acquiring a second pool connection — otherwise a pool sized smaller than the concurrent
    /// request count deadlocks every request against itself. Reproduces the hazard with a
    /// two-connection pool and enough concurrent onboarding requests to reveal it.
    #[sqlx::test(migrations = "./migrations")]
    async fn concurrent_onboarding_requests_do_not_self_starve_a_small_pool(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let small_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect_with((*pool.connect_options()).clone())
            .await
            .unwrap();
        let app = app(small_pool, communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "onboarding-pool").await;
        let uri = format!("/tenants/{tenant}/realms/{realm_id}/onboarding");

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let app = app.clone();
                let session = session.clone();
                let uri = uri.clone();
                tokio::spawn(async move {
                    send(&app, Method::GET, &uri, Some(&session), None)
                        .await
                        .status()
                })
            })
            .collect();
        for handle in handles {
            let status = tokio::time::timeout(std::time::Duration::from_secs(10), handle)
                .await
                .expect("concurrent onboarding requests must not deadlock a small pool")
                .unwrap();
            assert_eq!(status, StatusCode::OK);
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn resource_scope_and_key_management_remain_realm_scoped_and_keep_key_overlap(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "resource-admin").await;

        let resource: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/resources"),
                Some(&session),
                Some(json!({
                    "name": "Hello API",
                    "slug": format!("api-{}",uuid::Uuid::new_v4().simple()), "audience": "https://api.example.test",
                    "require_dpop": false
                })),
            )
            .await,
        )
        .await;
        let resource_id = resource["id"].as_str().unwrap();
        let scope = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/resources/{resource_id}/scopes"),
            Some(&session),
            Some(json!({ "name": "hello:read", "description": "Read hello" })),
        )
        .await;
        assert_eq!(scope.status(), StatusCode::CREATED);

        let duplicate = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/resources"),
            Some(&session),
            Some(json!({
                "name": "Duplicate audience",
                "slug": format!("api-{}",uuid::Uuid::new_v4().simple()), "audience": "https://api.example.test",
                "require_dpop": false
            })),
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);

        let listed: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/realms/{realm_id}/resources"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        let resources = listed.as_array().unwrap();
        assert_eq!(resources.len(), 1, "the rejected duplicate must not appear");
        assert_eq!(resources[0]["audience"], "https://api.example.test");
        assert_eq!(resources[0]["status"], "active");
        let listed_scopes = resources[0]["scopes"].as_array().unwrap();
        assert_eq!(listed_scopes.len(), 1);
        assert_eq!(listed_scopes[0]["name"], "hello:read");

        for _ in 0..2 {
            let key = send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/signing-keys"),
                Some(&session),
                Some(json!({})),
            )
            .await;
            assert_eq!(key.status(), StatusCode::CREATED);
        }
        let key_statuses: Vec<(String, bool)> = sqlx::query_as(
            "SELECT status,verify_until IS NOT NULL FROM signing_keys WHERE realm_id=$1 ORDER BY created_at",
        )
        .bind(&realm_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            key_statuses,
            vec![("retiring".into(), true), ("active".into(), false)]
        );

        let (_other_session, other_tenant, other_realm) =
            realm(&app, &communication, "resource-other").await;
        let foreign = send(
            &app,
            Method::POST,
            &format!("/tenants/{other_tenant}/realms/{other_realm}/resources"),
            Some(&session),
            Some(json!({
                "name": "Foreign",
                "slug": format!("api-{}",uuid::Uuid::new_v4().simple()), "audience": "https://foreign.example.test",
                "require_dpop": false
            })),
        )
        .await;
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

        let foreign_listed = send(
            &app,
            Method::GET,
            &format!("/tenants/{other_tenant}/realms/{other_realm}/resources"),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(
            foreign_listed.status(),
            StatusCode::NOT_FOUND,
            "a caller without authority in the foreign Tenant must never list another Realm's audiences"
        );

        let no_backend = app_without_key_backend(pool, communication);
        let refused = send(
            &no_backend,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/signing-keys"),
            Some(&session),
            Some(json!({})),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn onboarding_projection_tracks_machine_readiness_without_secret_material(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool, communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "onboarding").await;
        let onboarding_uri = format!("/tenants/{tenant}/realms/{realm_id}/onboarding");
        let empty: Value =
            decode(send(&app, Method::GET, &onboarding_uri, Some(&session), None).await).await;
        assert_eq!(empty["active_signing_key_count"], 0);
        assert_eq!(
            empty["checklist"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["code"] == "machine_ready")
                .unwrap()["state"],
            "not_applicable"
        );
        assert!(
            empty["endpoints"]
                .as_array()
                .unwrap()
                .iter()
                .any(|endpoint| endpoint["code"] == "token"
                    && endpoint["available"] == false
                    && endpoint["url"].is_null())
        );

        let resource: Value = decode(send(&app, Method::POST, &format!("/tenants/{tenant}/realms/{realm_id}/resources"), Some(&session), Some(json!({"name":"API","slug": format!("api-{}",uuid::Uuid::new_v4().simple()), "audience":"https://api.onboarding.test","require_dpop":false}))).await).await;
        let scope: Value = decode(
            send(
                &app,
                Method::POST,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/resources/{}/scopes",
                    resource["id"].as_str().unwrap()
                ),
                Some(&session),
                Some(json!({"name":"api:read","description":"Read API"})),
            )
            .await,
        )
        .await;
        let client: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients"),
                Some(&session),
                Some(json!({"name":"Agent","application_type":"machine_to_machine"})),
            )
            .await,
        )
        .await;
        let client_id = client["id"].as_str().unwrap();
        assert_eq!(
            send(
                &app,
                Method::POST,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{}",
                    scope["id"].as_str().unwrap()
                ),
                Some(&session),
                None
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        let _: Value = decode(
            send(
                &app,
                Method::POST,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/credentials"
                ),
                Some(&session),
                Some(json!({"expires_at":null})),
            )
            .await,
        )
        .await;
        assert_eq!(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/signing-keys"),
                Some(&session),
                Some(json!({}))
            )
            .await
            .status(),
            StatusCode::CREATED
        );

        let ready: Value =
            decode(send(&app, Method::GET, &onboarding_uri, Some(&session), None).await).await;
        assert_eq!(
            ready["checklist"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["code"] == "machine_ready")
                .unwrap()["state"],
            "complete"
        );
        assert!(
            ready["endpoints"]
                .as_array()
                .unwrap()
                .iter()
                .any(|endpoint| endpoint["code"] == "token"
                    && endpoint["available"] == true
                    && endpoint["url"].is_string())
        );
        let serialized = ready.to_string();
        for secret_shape in [
            "secret_verifier",
            "\"access_token\":",
            "\"refresh_token\":",
            "\"secret\":",
        ] {
            assert!(
                !serialized.contains(secret_shape),
                "{secret_shape} leaked into onboarding"
            );
        }
    }

    /// `endpoint_list`'s advertised discovery URL must be the literal path the discovery router
    /// registers (`/.well-known/oauth-authorization-server/realms/{slug}`), not a path built by
    /// concatenating onto `issuer` (which already ends in `/realms/{slug}`, producing the wrong
    /// shape).
    #[sqlx::test(migrations = "./migrations")]
    async fn onboarding_discovery_url_matches_the_registered_discovery_route(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool, communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "discovery-url").await;

        let onboarding: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/realms/{realm_id}/onboarding"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        let discovery_url = onboarding["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|endpoint| endpoint["code"] == "discovery")
            .unwrap()["url"]
            .as_str()
            .unwrap()
            .to_owned();

        let discovery_path = Url::parse(&discovery_url).unwrap().path().to_owned();
        assert_eq!(
            discovery_path,
            "/.well-known/oauth-authorization-server/realms/discovery-url"
        );
        let discovery_response = send(&app, Method::GET, &discovery_path, None, None).await;
        assert_eq!(discovery_response.status(), StatusCode::OK);
    }

    /// The onboarding checklist's `machine_ready` must agree with actual token-issuance
    /// readiness: a Client whose only credential has expired (but was never explicitly revoked)
    /// is not machine-ready, matching `protocol_issuance_ready`'s own expiry check.
    #[sqlx::test(migrations = "./migrations")]
    async fn machine_ready_is_false_when_the_only_credential_is_expired(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "expired-credential").await;
        let onboarding_uri = format!("/tenants/{tenant}/realms/{realm_id}/onboarding");

        let resource: Value = decode(send(&app, Method::POST, &format!("/tenants/{tenant}/realms/{realm_id}/resources"), Some(&session), Some(json!({"name":"API","slug": format!("api-{}",uuid::Uuid::new_v4().simple()), "audience":"https://api.expired.test","require_dpop":false}))).await).await;
        let scope: Value = decode(
            send(
                &app,
                Method::POST,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/resources/{}/scopes",
                    resource["id"].as_str().unwrap()
                ),
                Some(&session),
                Some(json!({"name":"api:read","description":"Read API"})),
            )
            .await,
        )
        .await;
        let client: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/oauth-clients"),
                Some(&session),
                Some(json!({"name":"Agent","application_type":"machine_to_machine"})),
            )
            .await,
        )
        .await;
        let client_id = client["id"].as_str().unwrap();
        assert_eq!(
            send(
                &app,
                Method::POST,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{}",
                    scope["id"].as_str().unwrap()
                ),
                Some(&session),
                None
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/signing-keys"),
                Some(&session),
                Some(json!({}))
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        let credential: Value = decode(
            send(
                &app,
                Method::POST,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/oauth-clients/{client_id}/credentials"
                ),
                Some(&session),
                Some(json!({"expires_at": null})),
            )
            .await,
        )
        .await;

        sqlx::query(
            "UPDATE client_credentials
             SET created_at=NOW() - INTERVAL '2 hours', expires_at=NOW() - INTERVAL '1 hour'
             WHERE id=$1",
        )
        .bind(credential["id"].as_str().unwrap())
        .execute(&pool)
        .await
        .unwrap();

        let onboarding: Value =
            decode(send(&app, Method::GET, &onboarding_uri, Some(&session), None).await).await;
        assert_eq!(
            onboarding["checklist"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["code"] == "machine_ready")
                .unwrap()["state"],
            "incomplete",
            "an expired-but-unrevoked credential must not count toward machine readiness"
        );
    }

    /// A Realm seeded with a minimal or legacy-shaped `security_config` (for example the empty
    /// object `docs/deployment.md` bootstraps with) must be readable through the onboarding
    /// projection, which strictly deserializes `RealmSecurityConfig`, not just through the
    /// lenient `.get()` fallbacks `discovery.rs`/`oauth.rs` use.
    #[sqlx::test(migrations = "./migrations")]
    async fn onboarding_tolerates_minimal_security_config(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "legacy-config").await;

        sqlx::query("UPDATE realms SET security_config='{}'::jsonb WHERE id=$1")
            .bind(&realm_id)
            .execute(&pool)
            .await
            .unwrap();

        let onboarding: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/realms/{realm_id}/onboarding"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(onboarding["realm"]["security"]["oidc_enabled"], false);
        assert_eq!(
            onboarding["realm"]["security"]["access_token_ttl_seconds"],
            900
        );
        assert_eq!(
            onboarding["realm"]["security"]["refresh_token_ttl_seconds"],
            1_209_600
        );
        assert_eq!(
            onboarding["realm"]["security"]["agent_token_ttl_seconds"],
            300
        );
        assert_eq!(
            onboarding["realm"]["security"]["authorization_code_ttl_seconds"],
            60
        );
        assert_eq!(
            onboarding["realm"]["security"]["refresh_token_rotation"],
            true
        );
        assert_eq!(onboarding["realm"]["security"]["dpop_policy"], "optional");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn realm_security_update_is_revision_safe_and_validates_refresh_policy(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "realm-security").await;
        let security = json!({
            "oidc_enabled": false,
            "access_token_ttl_seconds": 900,
            "refresh_token_ttl_seconds": 600,
            "agent_token_ttl_seconds": 300,
            "authorization_code_ttl_seconds": 60,
            "refresh_token_rotation": true,
            "dpop_policy": "optional"
        });
        let uri = format!("/tenants/{tenant}/realms/{realm_id}/security");
        let saved: Value = decode(
            send(
                &app,
                Method::PATCH,
                &uri,
                Some(&session),
                Some(json!({"expected_revision":1,"security":security})),
            )
            .await,
        )
        .await;
        assert_eq!(saved["refresh_token_ttl_seconds"], 600);
        let revision: i64 = sqlx::query_scalar("SELECT config_revision FROM realms WHERE id=$1")
            .bind(&realm_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(revision, 2);

        let stale = send(
            &app,
            Method::PATCH,
            &uri,
            Some(&session),
            Some(json!({"expected_revision":1,"security":saved})),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);
        let unsafe_ttl = send(
            &app,
            Method::PATCH,
            &uri,
            Some(&session),
            Some(json!({"expected_revision":2,"security":{
                "oidc_enabled":false,"access_token_ttl_seconds":900,"refresh_token_ttl_seconds":299,
                "agent_token_ttl_seconds":300,"authorization_code_ttl_seconds":60,
                "refresh_token_rotation":true,"dpop_policy":"optional"
            }})),
        )
        .await;
        assert_eq!(unsafe_ttl.status(), StatusCode::BAD_REQUEST);
        let unsupported_oidc = send(
            &app,
            Method::PATCH,
            &uri,
            Some(&session),
            Some(json!({"expected_revision":2,"security":{
                "oidc_enabled":true,"access_token_ttl_seconds":900,"refresh_token_ttl_seconds":600,
                "agent_token_ttl_seconds":300,"authorization_code_ttl_seconds":60,
                "refresh_token_rotation":true,"dpop_policy":"optional"
            }})),
        )
        .await;
        assert_eq!(unsupported_oidc.status(), StatusCode::BAD_REQUEST);
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn remaining_directories_keep_pagination_detail_and_authority_in_both_modes(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let router = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&router, &communication, "client-admin").await;
        let (foreign, foreign_tenant, foreign_realm) =
            realm(&router, &communication, "other-directories").await;
        let base = format!("/tenants/{tenant}/realms/{realm_id}");
        let resource: Value=decode(send(&router,Method::POST,&format!("{base}/resources"),Some(&session),Some(json!({"slug":"paged","name":"Paged API","audience":"https://pages.example.test"}))).await).await;
        let resource_id = resource["id"].as_str().unwrap();
        let scope: Value = decode(
            send(
                &router,
                Method::POST,
                &format!("{base}/resources/{resource_id}/scopes"),
                Some(&session),
                Some(json!({"name":"read","description":"Read pages"})),
            )
            .await,
        )
        .await;
        let scope_id = scope["id"].as_str().unwrap();
        let mut last_role = String::new();
        let mut last_management_role = String::new();
        for index in 0..30 {
            for (path, input) in [
                (
                    format!("{base}/users"),
                    json!({"display_name":format!("Paged {index:02}"),"email":format!("paged-{index}@example.test")}),
                ),
                (
                    format!("{base}/groups"),
                    json!({"name":format!("Paged {index:02}"),"slug":format!("paged-{index:02}")}),
                ),
                (
                    format!("{base}/roles"),
                    json!({"name":format!("Paged {index:02}"),"code":format!("paged_{index:02}"),"scope_ids":[scope_id]}),
                ),
                (
                    format!("/tenants/{tenant}/roles"),
                    json!({"name":format!("Paged {index:02}"),"code":format!("paged_{index:02}"),"permissions":["realm:read"]}),
                ),
                (
                    format!("/tenants/{tenant}/resource-sets"),
                    json!({"name":format!("Paged {index:02}"),"resources":[{"kind":"realm","selector":"all_of_kind"}]}),
                ),
            ] {
                let response =
                    send(&router, Method::POST, &path, Some(&session), Some(input)).await;
                assert_eq!(response.status(), StatusCode::CREATED, "{path}");
                let item: Value = decode(response).await;
                if path == format!("{base}/roles") {
                    last_role = item["id"].as_str().unwrap().to_owned();
                }
                if path == format!("/tenants/{tenant}/roles") {
                    last_management_role = item["id"].as_str().unwrap().to_owned();
                }
            }
        }
        for path in [
            format!("{base}/users/directory"),
            format!("{base}/groups/directory"),
            format!("{base}/roles/directory"),
            format!("/tenants/{tenant}/roles/directory"),
            format!("/tenants/{tenant}/resource-sets/directory"),
        ] {
            let first: Value = decode(
                send(
                    &router,
                    Method::GET,
                    &format!("{path}?q=Paged"),
                    Some(&session),
                    None,
                )
                .await,
            )
            .await;
            assert_eq!(first["items"].as_array().unwrap().len(), 25, "{path}");
            let cursor = first["next_cursor"].as_str().unwrap();
            let last: Value = decode(
                send(
                    &router,
                    Method::GET,
                    &format!("{path}?q=Paged&cursor={cursor}"),
                    Some(&session),
                    None,
                )
                .await,
            )
            .await;
            assert_eq!(last["items"].as_array().unwrap().len(), 5, "{path}");
            assert!(last["next_cursor"].is_null());
            assert_eq!(
                send(&router, Method::GET, &path, Some(&foreign), None)
                    .await
                    .status(),
                StatusCode::NOT_FOUND
            );
            let foreign_path = path
                .replace(&tenant, &foreign_tenant)
                .replace(&realm_id, &foreign_realm);
            assert_eq!(
                send(
                    &router,
                    Method::GET,
                    &format!("{foreign_path}?q=Paged&cursor={cursor}"),
                    Some(&foreign),
                    None
                )
                .await
                .status(),
                StatusCode::BAD_REQUEST
            );
            let filtered: Value = decode(
                send(
                    &router,
                    Method::GET,
                    &format!("{path}?q=Paged%202&sort=name_desc"),
                    Some(&session),
                    None,
                )
                .await,
            )
            .await;
            assert_eq!(filtered["items"].as_array().unwrap().len(), 10);
        }
        let role: Value = decode(
            send(
                &router,
                Method::GET,
                &format!("{base}/roles/{last_role}"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(role["code"], "paged_29");
        let management_role: Value = decode(
            send(
                &router,
                Method::GET,
                &format!("/tenants/{tenant}/roles/{last_management_role}"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(management_role["permissions"], json!(["realm:read"]));
        let user:String=sqlx::query_scalar("SELECT user_id FROM user_identifiers WHERE normalized_value='client-admin@example.test'").fetch_one(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_role_mappings(id,user_id,role_id,platform_scoped,realm_id) VALUES('urm_remaining_directories',$1,'rol_builtin_realm_administrator',FALSE,$2)").bind(user).bind(&realm_id).execute(&pool).await.unwrap();
        let standalone = standalone_app(pool, communication);
        for collection in ["users", "groups", "roles"] {
            let page: Value = decode(
                send(
                    &standalone,
                    Method::GET,
                    &format!("/realm/{realm_id}/{collection}/directory?q=Paged&limit=5"),
                    Some(&session),
                    None,
                )
                .await,
            )
            .await;
            assert_eq!(page["items"].as_array().unwrap().len(), 5);
            assert!(page["next_cursor"].is_string());
        }
        let role: Value = decode(
            send(
                &standalone,
                Method::GET,
                &format!("/realm/{realm_id}/roles/{last_role}"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(role["code"], "paged_29");
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn resource_scope_identity_and_role_catalog_are_explicit(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(&app, &communication, "scope-identity").await;
        let base = format!("/tenants/{tenant}/realms/{realm_id}");
        for slug in ["", "Bad", "api-", "1api"] {
            let response = send(
                &app,
                Method::POST,
                &format!("{base}/resources"),
                Some(&session),
                Some(
                    json!({"slug":slug,"name":"Invalid","audience":"https://invalid.example.test"}),
                ),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let mut ids = Vec::new();
        for slug in ["billing", "reports"] {
            let resource:Value=decode(send(&app,Method::POST,&format!("{base}/resources"),Some(&session),Some(json!({"slug":slug,"name":slug,"audience":format!("https://{slug}.example.test")}))).await).await;
            let id = resource["id"].as_str().unwrap();
            let duplicate=send(&app,Method::POST,&format!("{base}/resources"),Some(&session),Some(json!({"slug":slug,"name":"Duplicate","audience":format!("https://duplicate-{slug}.example.test")}))).await;
            assert_eq!(duplicate.status(), StatusCode::CONFLICT);
            let scope: Value = decode(
                send(
                    &app,
                    Method::POST,
                    &format!("{base}/resources/{id}/scopes"),
                    Some(&session),
                    Some(json!({"name":"read","description":"Read records"})),
                )
                .await,
            )
            .await;
            let scope_id = scope["id"].as_str().unwrap().to_owned();
            let renamed = send(
                &app,
                Method::PATCH,
                &format!("{base}/resources/{id}/scopes/{scope_id}"),
                Some(&session),
                Some(json!({"name":"write","description":"Write"})),
            )
            .await;
            assert_eq!(renamed.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let changed: Value = decode(
                send(
                    &app,
                    Method::PATCH,
                    &format!("{base}/resources/{id}/scopes/{scope_id}"),
                    Some(&session),
                    Some(json!({"description":"Updated description"})),
                )
                .await,
            )
            .await;
            assert_eq!(changed["name"], "read");
            assert_eq!(changed["qualified_name"], format!("{slug}:read"));
            ids.push((id.to_owned(), scope_id));
        }
        let catalog: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("{base}/roles/scope-catalog?limit=1"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(catalog["items"][0]["qualified_name"], "billing:read");
        assert!(catalog["next_cursor"].is_string());
        let role = send(
            &app,
            Method::POST,
            &format!("{base}/roles"),
            Some(&session),
            Some(json!({"code":"reader","name":"Reader","scope_ids":[ids[0].1,ids[1].1]})),
        )
        .await;
        assert_eq!(role.status(), StatusCode::CREATED);
        let removed = send(
            &app,
            Method::DELETE,
            &format!("{base}/resources/{}/scopes/{}", ids[0].0, ids[0].1),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(removed.status(), StatusCode::CONFLICT);
    }
}

#[utoipa::path(delete, path = "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}",
 params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path)),
 responses((status = 204, description = "Deleted"), (status = 404, description = "Not found"), (status = 409, description = "Remove assignments first")), security(("managementSession" = [])))]
async fn delete_client(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(ClientPath {
        tenant_id,
        realm_id,
        client_id,
    }): Path<ClientPath>,
) -> Result<StatusCode, KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    crate::realm_retirement::retire(&mut tx, &realm_id, &client_id, true).await?;
    crate::plane_audit::append(
        &mut tx,
        crate::plane_audit::AuditActor::management(&context, tenant_id.as_deref()),
        crate::plane_audit::AuditEvent::new(
            "oauth_client.deleted",
            crate::plane_audit::AuditTarget::new("oauth_client", &client_id).in_realm(&realm_id),
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
