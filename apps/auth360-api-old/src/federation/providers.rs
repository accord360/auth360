use crate::{
    AppState,
    context::ManagementRequestContext,
    contracts::{permissions::ConsolePermission, secrets::SecretInput},
    domain::new_id,
    error::KernelError,
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
    secret_custody::{SecretContext, SecretStore},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::HeaderMap,
    routing::get,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};

#[derive(Clone, Default, Deserialize)]
pub(super) struct Context {
    pub tenant_id: Option<String>,
    pub realm_id: Option<String>,
    #[serde(default)]
    pub provider_id: String,
}
impl Context {
    pub fn prefix(&self) -> &'static str {
        if self.realm_id.is_some() {
            "realm"
        } else {
            "management"
        }
    }
    pub fn plane(&self) -> &'static str {
        if self.realm_id.is_some() {
            "application"
        } else {
            "management"
        }
    }
    pub fn scope(&self, alias: &str, n: usize) -> String {
        if self.realm_id.is_some() {
            format!("{alias}.realm_id=${n}")
        } else {
            format!("${n}::text IS NULL")
        }
    }
}
#[derive(Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub(super) struct Provider {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub issuer: String,
    pub client_id: String,
    pub enabled: bool,
    pub allow_signup: bool,
    pub revision: i64,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct ProviderInput {
    name: String,
    kind: String,
    issuer: String,
    client_id: String,
    client_secret: Option<SecretInput>,
    enabled: bool,
    #[serde(default)]
    allow_signup: bool,
    expected_revision: Option<i64>,
}
const COLUMNS: &str = "p.id,p.name,p.kind,p.issuer,p.client_id,p.enabled,p.allow_signup,p.revision";
pub(crate) fn management_router() -> Router<AppState> {
    Router::new()
        .route(
            "/management/login-providers",
            get(management_list).post(management_create),
        )
        .route(
            "/management/login-providers/{provider_id}",
            get(management_read).patch(management_update),
        )
}
pub(crate) fn router() -> Router<AppState> {
    routes("/tenants/{tenant_id}/realms/{realm_id}")
}
pub(crate) fn standalone_router() -> Router<AppState> {
    routes("/realm/{realm_id}")
}
fn routes(prefix: &str) -> Router<AppState> {
    Router::new()
        .route(&format!("{prefix}/login-providers"), get(list).post(create))
        .route(
            &format!("{prefix}/login-providers/{{provider_id}}"),
            get(read).patch(update),
        )
}
async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &ManagementRequestContext,
    p: &Context,
    write: bool,
) -> Result<(), KernelError> {
    if let Some(realm) = &p.realm_id {
        crate::realm_identity::require_realm_authority(
            tx,
            ctx,
            p.tenant_id.as_deref(),
            realm,
            if write {
                ConsolePermission::RealmManage
            } else {
                ConsolePermission::RealmRead
            },
        )
        .await
    } else {
        // Only deployment-wide authority can configure management trust, never a Tenant owner.
        let grants:Vec<String>=sqlx::query_scalar("SELECT m.id FROM user_role_mappings m JOIN role_permission_mappings p ON p.role_id=m.role_id JOIN users u ON u.id=m.user_id WHERE m.user_id=$1 AND u.status='active' AND m.platform_scoped AND m.revoked_at IS NULL AND (m.expires_at IS NULL OR m.expires_at>NOW()) AND p.permission_code=$2 FOR SHARE OF m,p,u")
            .bind(&ctx.user_id).bind(ConsolePermission::PlatformManage.canonical_code()).fetch_all(&mut **tx).await?;
        if !grants.is_empty() {
            Ok(())
        } else {
            Err(KernelError::not_found("login provider"))
        }
    }
}
pub(super) async fn provider(
    db: &mut sqlx::PgConnection,
    p: &Context,
    lock: bool,
) -> Result<Provider, KernelError> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM {}_login_providers p WHERE ({}) AND p.id=$2 {}",
        p.prefix(),
        p.scope("p", 1),
        if lock { "FOR UPDATE" } else { "" }
    ))
    .bind(&p.realm_id)
    .bind(&p.provider_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| KernelError::not_found("login provider"))
}
async fn directory(
    state: &AppState,
    ctx: &ManagementRequestContext,
    p: &Context,
) -> Result<Vec<Provider>, KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(&mut tx, ctx, p, false).await?;
    let result = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM {}_login_providers p WHERE ({}) ORDER BY p.id LIMIT 100",
        p.prefix(),
        p.scope("p", 1)
    ))
    .bind(&p.realm_id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result)
}
async fn detail(
    state: &AppState,
    ctx: &ManagementRequestContext,
    p: &Context,
) -> Result<Provider, KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(&mut tx, ctx, p, false).await?;
    let result = provider(&mut tx, p, false).await?;
    tx.commit().await?;
    Ok(result)
}
async fn save(
    state: &AppState,
    ctx: &ManagementRequestContext,
    mut p: Context,
    input: ProviderInput,
) -> Result<Provider, KernelError> {
    let issuer = super::protocol::valid_url(&input.issuer)?;
    if issuer.query().is_some()
        || input.name.trim().is_empty()
        || input.name.len() > 120
        || input.client_id.trim().is_empty()
        || input.client_id.len() > 512
        || !["google", "microsoft", "custom"].contains(&input.kind.as_str())
        || (input.kind == "google" && input.issuer != "https://accounts.google.com")
        || (input.kind == "microsoft"
            && (issuer.host_str() != Some("login.microsoftonline.com")
                || !issuer.path().ends_with("/v2.0")
                || ["/common/", "/organizations/", "/consumers/"]
                    .iter()
                    .any(|v| issuer.path().starts_with(v))))
    {
        return Err(KernelError::validation(
            "Invalid provider configuration; Microsoft requires a tenant-specific issuer",
        ));
    }
    let mut tx = state.db().begin().await?;
    if let Some(realm) = &p.realm_id {
        crate::scope_authority::lock_realm(&mut tx, realm).await?;
    }
    if p.realm_id.is_none() {
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('management-login-providers',0))",
        )
        .execute(&mut *tx)
        .await?;
    }
    authorize(&mut tx, ctx, &p, true).await?;
    let creating = p.provider_id.is_empty();
    if creating {
        if input.expected_revision.is_some() {
            return Err(KernelError::validation("New providers have no revision"));
        }
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM {}_login_providers p WHERE ({})",
            p.prefix(),
            p.scope("p", 1)
        ))
        .bind(&p.realm_id)
        .fetch_one(&mut *tx)
        .await?;
        if count >= 100 {
            return Err(KernelError::validation("Provider limit reached"));
        }
        p.provider_id = new_id("idp");
    } else {
        let old = provider(&mut tx, &p, true).await?;
        if input.expected_revision != Some(old.revision) {
            return Err(KernelError::revision_conflict(
                "Provider changed; reload",
                old.revision,
            ));
        }
        if old.issuer != input.issuer || old.client_id != input.client_id || old.kind != input.kind
        {
            return Err(KernelError::validation(
                "Issuer, client ID and provider kind are immutable; create a replacement provider",
            ));
        }
    }
    let secret = if let Some(value) = input.client_secret {
        if value.0.is_empty() || value.0.len() > 8192 {
            return Err(KernelError::validation("Invalid client secret length"));
        }
        let value = zeroize::Zeroizing::new(value.0);
        let store = state
            .custody
            .as_ref()
            .ok_or_else(|| KernelError::unavailable_capability("secret_custody"))?;
        let sc = SecretContext {
            plane: p.plane().into(),
            realm_id: p.realm_id.clone(),
            purpose: "provider_client_secret".into(),
            record_id: new_id("sec"),
            version: 1,
        };
        let envelope = store.seal(&sc, value.as_bytes()).await?;
        sqlx::query("INSERT INTO encrypted_secret_records(id,plane,realm_id,purpose,label) VALUES($1,$2,$3,$4,$5)")
            .bind(&sc.record_id).bind(&sc.plane).bind(&sc.realm_id).bind(&sc.purpose).bind(&input.name).execute(&mut *tx).await?;
        crate::secret_custody::insert_version(&mut tx, &sc, envelope).await?;
        Some(sc.record_id)
    } else {
        None
    };
    if creating {
        let query = if p.realm_id.is_some() {
            "INSERT INTO realm_login_providers(id,realm_id,name,kind,issuer,client_id,enabled,allow_signup,secret_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)"
        } else {
            "INSERT INTO management_login_providers(id,name,kind,issuer,client_id,enabled,allow_signup,secret_id) SELECT $1,$3,$4,$5,$6,$7,$8,$9 WHERE $2::text IS NULL"
        };
        sqlx::query(query)
            .bind(&p.provider_id)
            .bind(&p.realm_id)
            .bind(input.name.trim())
            .bind(input.kind)
            .bind(input.issuer)
            .bind(input.client_id)
            .bind(input.enabled)
            .bind(input.allow_signup)
            .bind(secret)
            .execute(&mut *tx)
            .await?;
    } else {
        sqlx::query(&format!("UPDATE {}_login_providers p SET name=$3,enabled=$4,allow_signup=$5,secret_id=COALESCE($6,secret_id),revision=revision+1,updated_at=NOW() WHERE ({}) AND id=$2",p.prefix(),p.scope("p",1)))
            .bind(&p.realm_id).bind(&p.provider_id).bind(input.name.trim()).bind(input.enabled).bind(input.allow_signup).bind(secret).execute(&mut *tx).await?;
    }
    let mut target = AuditTarget::new("login_provider", &p.provider_id);
    if let Some(realm) = &p.realm_id {
        target = target.in_realm(realm);
    }
    plane_audit::append(
        &mut tx,
        AuditActor::management(ctx, p.tenant_id.as_deref()),
        AuditEvent::new("login_provider.configuration_changed", target),
    )
    .await?;
    let result = provider(&mut tx, &p, false).await?;
    tx.commit().await?;
    Ok(result)
}
// All inputs/outputs are metadata except write-only client_secret. Native server forms own it.
#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/login-providers", operation_id = "federation_providers_list", tag = "federated_authentication",
    params(("tenant_id" = String, Path, description = "Bound resource identifier"),("realm_id" = String, Path, description = "Bound resource identifier")),
    responses((status = 200, description = "Success; no-store", body = Vec<Provider>),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn list(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Context>,
) -> Result<(HeaderMap, Json<Vec<Provider>>), KernelError> {
    Ok((no_store_headers(), Json(directory(&s, &c, &p).await?)))
}
#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/login-providers/{provider_id}", operation_id = "federation_providers_read", tag = "federated_authentication",
    params(("tenant_id" = String, Path, description = "Bound resource identifier"),("realm_id" = String, Path, description = "Bound resource identifier"),("provider_id" = String, Path, description = "Bound resource identifier")),
    responses((status = 200, description = "Success; no-store", body = Provider),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn read(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Context>,
) -> Result<(HeaderMap, Json<Provider>), KernelError> {
    Ok((no_store_headers(), Json(detail(&s, &c, &p).await?)))
}
#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/login-providers", operation_id = "federation_providers_create", tag = "federated_authentication",
    params(("tenant_id" = String, Path, description = "Bound resource identifier"),("realm_id" = String, Path, description = "Bound resource identifier")),
    request_body = ProviderInput,
    responses((status = 200, description = "Success; no-store", body = Provider),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn create(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Context>,
    Json(i): Json<ProviderInput>,
) -> Result<(HeaderMap, Json<Provider>), KernelError> {
    Ok((no_store_headers(), Json(save(&s, &c, p, i).await?)))
}
#[utoipa::path(patch, path = "/tenants/{tenant_id}/realms/{realm_id}/login-providers/{provider_id}", operation_id = "federation_providers_update", tag = "federated_authentication",
    params(("tenant_id" = String, Path, description = "Bound resource identifier"),("realm_id" = String, Path, description = "Bound resource identifier"),("provider_id" = String, Path, description = "Bound resource identifier")),
    request_body = ProviderInput,
    responses((status = 200, description = "Success; no-store", body = Provider),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn update(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Context>,
    Json(i): Json<ProviderInput>,
) -> Result<(HeaderMap, Json<Provider>), KernelError> {
    Ok((no_store_headers(), Json(save(&s, &c, p, i).await?)))
}
#[utoipa::path(get, path = "/management/login-providers", operation_id = "federation_providers_management_list", tag = "federated_authentication",
    responses((status = 200, description = "Success; no-store", body = Vec<Provider>),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn management_list(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
) -> Result<(HeaderMap, Json<Vec<Provider>>), KernelError> {
    Ok((
        no_store_headers(),
        Json(directory(&s, &c, &Context::default()).await?),
    ))
}
#[utoipa::path(get, path = "/management/login-providers/{provider_id}", operation_id = "federation_providers_management_read", tag = "federated_authentication",
    params(("provider_id" = String, Path, description = "Bound resource identifier")),
    responses((status = 200, description = "Success; no-store", body = Provider),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn management_read(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Context>,
) -> Result<(HeaderMap, Json<Provider>), KernelError> {
    Ok((no_store_headers(), Json(detail(&s, &c, &p).await?)))
}
#[utoipa::path(post, path = "/management/login-providers", operation_id = "federation_providers_management_create", tag = "federated_authentication",
    request_body = ProviderInput,
    responses((status = 200, description = "Success; no-store", body = Provider),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn management_create(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Json(i): Json<ProviderInput>,
) -> Result<(HeaderMap, Json<Provider>), KernelError> {
    Ok((
        no_store_headers(),
        Json(save(&s, &c, Context::default(), i).await?),
    ))
}
#[utoipa::path(patch, path = "/management/login-providers/{provider_id}", operation_id = "federation_providers_management_update", tag = "federated_authentication",
    params(("provider_id" = String, Path, description = "Bound resource identifier")),
    request_body = ProviderInput,
    responses((status = 200, description = "Success; no-store", body = Provider),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn management_update(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Context>,
    Json(i): Json<ProviderInput>,
) -> Result<(HeaderMap, Json<Provider>), KernelError> {
    Ok((no_store_headers(), Json(save(&s, &c, p, i).await?)))
}
