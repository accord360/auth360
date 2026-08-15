use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use shared::{
    AuditEventQuery, AuditEventRecord, CapabilityManifest, ClientAllowedScope, ClientAuthMethod,
    CollectionQuery, ConsoleCapability, LifecycleStatus, OAuthClient, OAuthClientType, Page, Realm,
    ResourceServer, SigningAlgorithm, SigningKeyMetadata, SigningKeyStatus, TokenProfile,
};
use sqlx::FromRow;

use crate::{AppState, error::KernelError, operator::ManagementContext};

const DEFAULT_LIMIT: i64 = 25;
const MAX_LIMIT: i64 = 100;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/capabilities", get(capabilities))
        .route("/realms", get(list_realms))
        .route("/realms/{realm_id}/clients", get(list_clients))
        .route("/realms/{realm_id}/resource-servers", get(list_resources))
        .route(
            "/realms/{realm_id}/clients/{client_id}/allowed-scopes",
            get(list_allowed_scopes),
        )
        .route("/realms/{realm_id}/signing-keys", get(list_signing_keys))
        .route(
            "/realms/{realm_id}/signing-keys/{key_id}",
            get(get_signing_key),
        )
        .route("/realms/{realm_id}/audit-events", get(list_audit_events))
        .route(
            "/realms/{realm_id}/audit-events/{audit_event_id}",
            get(get_audit_event),
        )
}

async fn capabilities(State(state): State<AppState>) -> Json<CapabilityManifest> {
    let mut capabilities = vec![
        ConsoleCapability::RealmManagement,
        ConsoleCapability::OAuthClientManagement,
        ConsoleCapability::ResourceScopeManagement,
        ConsoleCapability::SigningKeyManagement,
        ConsoleCapability::AuthorizationServerMetadata,
        ConsoleCapability::Jwks,
        ConsoleCapability::SecurityAuditQuery,
    ];
    if state.security().operator_access_enabled {
        capabilities.extend([
            ConsoleCapability::OperatorAuthentication,
            ConsoleCapability::SessionManagement,
            ConsoleCapability::AuthorizationManagement,
        ]);
    }
    if state.security().principal_identity_enabled {
        capabilities.extend([
            ConsoleCapability::UserRead,
            ConsoleCapability::UserManagement,
            ConsoleCapability::UserPasswordCredentials,
        ]);
    }
    if state.security().user_authentication_enabled {
        capabilities.extend([
            ConsoleCapability::UserAuthentication,
            ConsoleCapability::UserSessionRead,
            ConsoleCapability::UserSessionRevocation,
        ]);
    }
    Json(CapabilityManifest {
        api_version: "v1".into(),
        capabilities,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CursorValue {
    timestamp: String,
    id: String,
}

fn encode_cursor(timestamp: DateTime<Utc>, id: String) -> Result<String, KernelError> {
    let value = CursorValue {
        timestamp: timestamp.to_rfc3339(),
        id,
    };
    let bytes = serde_json::to_vec(&value).map_err(|_| KernelError::Internal)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn decode_cursor(
    value: Option<&str>,
) -> Result<(Option<DateTime<Utc>>, Option<String>), KernelError> {
    let Some(value) = value else {
        return Ok((None, None));
    };
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| KernelError::field_validation("cursor", "cursor is invalid"))?;
    let cursor: CursorValue = serde_json::from_slice(&decoded)
        .map_err(|_| KernelError::field_validation("cursor", "cursor is invalid"))?;
    let timestamp = DateTime::parse_from_rfc3339(&cursor.timestamp)
        .map_err(|_| KernelError::field_validation("cursor", "cursor is invalid"))?
        .with_timezone(&Utc);
    Ok((Some(timestamp), Some(cursor.id)))
}

fn page_limit(limit: Option<u32>) -> Result<i64, KernelError> {
    let limit = i64::from(limit.unwrap_or(DEFAULT_LIMIT as u32));
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(KernelError::field_validation(
            "limit",
            "limit must be between 1 and 100",
        ));
    }
    Ok(limit)
}

fn search_pattern(search: Option<String>) -> Result<Option<String>, KernelError> {
    search
        .map(|value| {
            let value = value.trim();
            if value.len() > 200 {
                Err(KernelError::field_validation(
                    "search",
                    "search must not exceed 200 characters",
                ))
            } else if value.is_empty() {
                Ok(None)
            } else {
                Ok(Some(format!("%{value}%")))
            }
        })
        .transpose()
        .map(Option::flatten)
}

fn lifecycle_filter(status: Option<String>) -> Result<Option<String>, KernelError> {
    match status.as_deref() {
        None => Ok(None),
        Some("active" | "disabled") => Ok(status),
        Some(_) => Err(KernelError::field_validation(
            "status",
            "status must be active or disabled",
        )),
    }
}

fn timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn lifecycle(value: &str) -> Result<LifecycleStatus, KernelError> {
    match value {
        "active" => Ok(LifecycleStatus::Active),
        "disabled" => Ok(LifecycleStatus::Disabled),
        _ => Err(KernelError::Internal),
    }
}

#[derive(FromRow)]
struct RealmRow {
    id: String,
    workspace_id: String,
    created_by_operator_id: Option<String>,
    slug: String,
    name: String,
    issuer: String,
    status: String,
    security_config: Value,
    config_revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl RealmRow {
    fn into_model(self) -> Result<Realm, KernelError> {
        Ok(Realm {
            id: self.id,
            workspace_id: self.workspace_id,
            created_by_operator_id: self.created_by_operator_id,
            slug: self.slug,
            name: self.name,
            issuer: self.issuer,
            status: lifecycle(&self.status)?,
            security: serde_json::from_value(self.security_config)
                .map_err(|_| KernelError::Internal)?,
            revision: self.config_revision,
            created_at: timestamp(self.created_at),
            updated_at: timestamp(self.updated_at),
        })
    }
}

async fn list_realms(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Query(query): Query<CollectionQuery>,
) -> Result<Json<Page<Realm>>, KernelError> {
    let limit = page_limit(query.limit)?;
    let search = search_pattern(query.search)?;
    let status = lifecycle_filter(query.status)?;
    let (cursor_time, cursor_id) = decode_cursor(query.cursor.as_deref())?;
    let mut rows = sqlx::query_as::<_, RealmRow>(
        "SELECT id, workspace_id, created_by_operator_id, slug, name, issuer, status, security_config, config_revision,
                created_at, updated_at
         FROM realms
         WHERE ($1::TEXT IS NULL OR status = $1)
           AND ($2::TEXT IS NULL OR name ILIKE $2 OR slug ILIKE $2 OR id ILIKE $2)
           AND ($3::TIMESTAMPTZ IS NULL OR (created_at, id) > ($3, $4))
           AND ($5::BOOLEAN OR EXISTS(
             SELECT 1 FROM operator_role_assignments a
             JOIN operator_role_permissions rp ON rp.role_id=a.role_id
             WHERE a.operator_id=$6 AND a.revoked_at IS NULL
               AND rp.permission_code='realm_read'
               AND (a.realm_id IS NULL OR a.realm_id=realms.id))
             OR EXISTS(SELECT 1 FROM customer_workspace_memberships m
               WHERE m.operator_id=$6 AND m.workspace_id=realms.workspace_id
                 AND m.role='owner' AND m.revoked_at IS NULL)
             OR EXISTS(SELECT 1 FROM management_access_grants g
               WHERE g.operator_id=$6 AND g.realm_id=realms.id AND g.revoked_at IS NULL))
           OR ($7::TEXT IS NOT NULL AND realms.workspace_id=$7 AND EXISTS(
             SELECT 1 FROM workspace_users selected
             WHERE selected.workspace_id=$7 AND selected.id=$8 AND selected.status='active'
               AND (selected.membership_role='owner'
                 OR EXISTS(SELECT 1 FROM workspace_user_role_assignments assignment
                   JOIN management_role_permissions permission ON permission.role_id=assignment.role_id
                   WHERE assignment.workspace_id=$7 AND assignment.workspace_user_id=$8
                     AND assignment.revoked_at IS NULL AND permission.permission_code='realm:read'
                     AND (assignment.target_type='workspace'
                       OR (assignment.target_type='realm' AND assignment.realm_id=realms.id)))
                 OR EXISTS(SELECT 1 FROM workspace_user_management_grants grant_record
                   JOIN workspace_user_management_grant_permissions permission ON permission.grant_id=grant_record.id
                   WHERE grant_record.workspace_id=$7 AND grant_record.workspace_user_id=$8
                     AND grant_record.revoked_at IS NULL
                     AND (grant_record.expires_at IS NULL OR grant_record.expires_at>NOW())
                     AND permission.permission_code='realm:read'
                     AND (grant_record.target_type='workspace'
                       OR (grant_record.target_type='realm' AND grant_record.realm_id=realms.id))))))
         ORDER BY created_at, id
         LIMIT $9",
    )
    .bind(status)
    .bind(search)
    .bind(cursor_time)
    .bind(cursor_id)
    .bind(context.legacy_bootstrap)
    .bind(context.operator_id.as_deref())
    .bind(context.workspace_id.as_deref())
    .bind(context.workspace_user_id.as_deref())
    .bind(limit + 1)
    .fetch_all(state.db())
    .await?;
    let next_cursor = if rows.len() as i64 > limit {
        let overflow = rows.pop().expect("overflow row exists");
        let last = rows.last().unwrap_or(&overflow);
        Some(encode_cursor(last.created_at, last.id.clone())?)
    } else {
        None
    };
    Ok(Json(Page {
        items: rows
            .into_iter()
            .map(RealmRow::into_model)
            .collect::<Result<_, _>>()?,
        next_cursor,
    }))
}

#[derive(FromRow)]
struct ClientRow {
    id: String,
    realm_id: String,
    workspace_id: String,
    created_by_operator_id: Option<String>,
    name: String,
    client_type: String,
    status: String,
    token_endpoint_auth_method: String,
    grant_types: Vec<String>,
    require_pkce: bool,
    require_dpop: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl ClientRow {
    fn into_model(self) -> Result<OAuthClient, KernelError> {
        Ok(OAuthClient {
            id: self.id,
            realm_id: self.realm_id,
            workspace_id: self.workspace_id,
            created_by_operator_id: self.created_by_operator_id,
            name: self.name,
            client_type: match self.client_type.as_str() {
                "public" => OAuthClientType::Public,
                "confidential" => OAuthClientType::Confidential,
                _ => return Err(KernelError::Internal),
            },
            status: lifecycle(&self.status)?,
            token_endpoint_auth_method: match self.token_endpoint_auth_method.as_str() {
                "none" => ClientAuthMethod::None,
                "client_secret_basic" => ClientAuthMethod::ClientSecretBasic,
                "private_key_jwt" => ClientAuthMethod::PrivateKeyJwt,
                _ => return Err(KernelError::Internal),
            },
            grant_types: self.grant_types,
            require_pkce: self.require_pkce,
            require_dpop: self.require_dpop,
            created_at: timestamp(self.created_at),
            updated_at: timestamp(self.updated_at),
        })
    }
}

async fn list_clients(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path(realm_id): Path<String>,
    Query(query): Query<CollectionQuery>,
) -> Result<Json<Page<OAuthClient>>, KernelError> {
    let limit = page_limit(query.limit)?;
    let search = search_pattern(query.search)?;
    let status = lifecycle_filter(query.status)?;
    let (cursor_time, cursor_id) = decode_cursor(query.cursor.as_deref())?;
    let mut rows = sqlx::query_as::<_, ClientRow>(
        "SELECT id, realm_id, workspace_id, created_by_operator_id, name, client_type, status, token_endpoint_auth_method,
                grant_types, require_pkce, require_dpop, created_at, updated_at
         FROM oauth_clients
         WHERE realm_id = $1
           AND ($2::TEXT IS NULL OR status = $2)
           AND ($3::TEXT IS NULL OR name ILIKE $3 OR id ILIKE $3)
           AND ($4::TIMESTAMPTZ IS NULL OR (created_at, id) > ($4, $5))
           AND ($6::BOOLEAN OR EXISTS(SELECT 1 FROM operator_role_assignments a
             JOIN operator_role_permissions p ON p.role_id=a.role_id
             WHERE a.operator_id=$7 AND a.revoked_at IS NULL AND p.permission_code='client_read'
               AND (a.realm_id IS NULL OR a.realm_id=oauth_clients.realm_id))
             OR EXISTS(SELECT 1 FROM customer_workspace_memberships m
               WHERE m.operator_id=$7 AND m.workspace_id=oauth_clients.workspace_id
                 AND m.role='owner' AND m.revoked_at IS NULL)
             OR EXISTS(SELECT 1 FROM management_access_grants g
               JOIN management_access_grant_permissions p ON p.grant_id=g.id
               WHERE g.operator_id=$7 AND g.realm_id=oauth_clients.realm_id AND g.revoked_at IS NULL
                 AND p.permission_code='client_read'
                 AND (g.target_type='realm' OR g.client_id=oauth_clients.id)))
           OR ($8::TEXT IS NOT NULL AND oauth_clients.workspace_id=$8 AND EXISTS(
             SELECT 1 FROM workspace_users selected
             WHERE selected.workspace_id=$8 AND selected.id=$9 AND selected.status='active'
               AND (selected.membership_role='owner'
                 OR EXISTS(SELECT 1 FROM workspace_user_role_assignments assignment
                   JOIN management_role_permissions permission ON permission.role_id=assignment.role_id
                   WHERE assignment.workspace_id=$8 AND assignment.workspace_user_id=$9
                     AND assignment.revoked_at IS NULL AND permission.permission_code='client:read'
                     AND (assignment.target_type='workspace'
                       OR (assignment.target_type='realm' AND assignment.realm_id=oauth_clients.realm_id)
                       OR (assignment.target_type='client' AND assignment.realm_id=oauth_clients.realm_id AND assignment.client_id=oauth_clients.id)))
                 OR EXISTS(SELECT 1 FROM workspace_user_management_grants grant_record
                   JOIN workspace_user_management_grant_permissions permission ON permission.grant_id=grant_record.id
                   WHERE grant_record.workspace_id=$8 AND grant_record.workspace_user_id=$9
                     AND grant_record.revoked_at IS NULL
                     AND (grant_record.expires_at IS NULL OR grant_record.expires_at>NOW())
                     AND permission.permission_code='client:read'
                     AND (grant_record.target_type='workspace'
                       OR (grant_record.target_type='realm' AND grant_record.realm_id=oauth_clients.realm_id)
                       OR (grant_record.target_type='client' AND grant_record.realm_id=oauth_clients.realm_id AND grant_record.client_id=oauth_clients.id))))))
         ORDER BY created_at, id LIMIT $10",
    )
    .bind(realm_id)
    .bind(status)
    .bind(search)
    .bind(cursor_time)
    .bind(cursor_id)
    .bind(context.legacy_bootstrap)
    .bind(context.operator_id.as_deref())
    .bind(context.workspace_id.as_deref())
    .bind(context.workspace_user_id.as_deref())
    .bind(limit + 1)
    .fetch_all(state.db())
    .await?;
    let next_cursor = take_next_cursor(&mut rows, limit, |row| (row.created_at, row.id.clone()))?;
    Ok(Json(Page {
        items: rows
            .into_iter()
            .map(ClientRow::into_model)
            .collect::<Result<_, _>>()?,
        next_cursor,
    }))
}

#[derive(FromRow)]
struct ResourceRow {
    id: String,
    realm_id: String,
    workspace_id: String,
    created_by_operator_id: Option<String>,
    name: String,
    audience: String,
    status: String,
    token_profile: String,
    require_dpop: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl ResourceRow {
    fn into_model(self) -> Result<ResourceServer, KernelError> {
        if self.token_profile != "jwt" {
            return Err(KernelError::Internal);
        }
        Ok(ResourceServer {
            id: self.id,
            realm_id: self.realm_id,
            workspace_id: self.workspace_id,
            created_by_operator_id: self.created_by_operator_id,
            name: self.name,
            audience: self.audience,
            status: lifecycle(&self.status)?,
            token_profile: TokenProfile::Jwt,
            require_dpop: self.require_dpop,
            created_at: timestamp(self.created_at),
            updated_at: timestamp(self.updated_at),
        })
    }
}

async fn list_resources(
    State(state): State<AppState>,
    Path(realm_id): Path<String>,
    Query(query): Query<CollectionQuery>,
) -> Result<Json<Page<ResourceServer>>, KernelError> {
    let limit = page_limit(query.limit)?;
    let search = search_pattern(query.search)?;
    let status = lifecycle_filter(query.status)?;
    let (cursor_time, cursor_id) = decode_cursor(query.cursor.as_deref())?;
    let mut rows = sqlx::query_as::<_, ResourceRow>(
        "SELECT id, realm_id, workspace_id, created_by_operator_id, name, audience, status, token_profile, require_dpop,
                created_at, updated_at FROM resource_servers
         WHERE realm_id = $1 AND ($2::TEXT IS NULL OR status = $2)
           AND ($3::TEXT IS NULL OR name ILIKE $3 OR audience ILIKE $3 OR id ILIKE $3)
           AND ($4::TIMESTAMPTZ IS NULL OR (created_at, id) > ($4, $5))
         ORDER BY created_at, id LIMIT $6",
    )
    .bind(realm_id)
    .bind(status)
    .bind(search)
    .bind(cursor_time)
    .bind(cursor_id)
    .bind(limit + 1)
    .fetch_all(state.db())
    .await?;
    let next_cursor = take_next_cursor(&mut rows, limit, |row| (row.created_at, row.id.clone()))?;
    Ok(Json(Page {
        items: rows
            .into_iter()
            .map(ResourceRow::into_model)
            .collect::<Result<_, _>>()?,
        next_cursor,
    }))
}

async fn list_allowed_scopes(
    State(state): State<AppState>,
    Path((realm_id, client_id)): Path<(String, String)>,
    Query(query): Query<CollectionQuery>,
) -> Result<Json<Page<ClientAllowedScope>>, KernelError> {
    let limit = page_limit(query.limit)?;
    let (cursor_time, cursor_id) = decode_cursor(query.cursor.as_deref())?;
    let mut rows: Vec<(String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT client_id, scope_id, created_at FROM client_allowed_scopes
         WHERE realm_id = $1 AND client_id = $2
           AND ($3::TIMESTAMPTZ IS NULL OR (created_at, scope_id) > ($3, $4))
         ORDER BY created_at, scope_id LIMIT $5",
    )
    .bind(realm_id)
    .bind(client_id)
    .bind(cursor_time)
    .bind(cursor_id)
    .bind(limit + 1)
    .fetch_all(state.db())
    .await?;
    let next_cursor = take_next_cursor(&mut rows, limit, |row| (row.2, row.1.clone()))?;
    Ok(Json(Page {
        items: rows
            .into_iter()
            .map(|(client_id, scope_id, created_at)| ClientAllowedScope {
                client_id,
                scope_id,
                created_at: timestamp(created_at),
            })
            .collect(),
        next_cursor,
    }))
}

#[derive(FromRow)]
struct SigningKeyRow {
    id: String,
    realm_id: String,
    kid: String,
    algorithm: String,
    status: String,
    public_jwk: Value,
    not_before: DateTime<Utc>,
    sign_until: Option<DateTime<Utc>>,
    verify_until: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl SigningKeyRow {
    fn into_model(self) -> Result<SigningKeyMetadata, KernelError> {
        Ok(SigningKeyMetadata {
            id: self.id,
            realm_id: self.realm_id,
            kid: self.kid,
            algorithm: match self.algorithm.as_str() {
                "ES256" => SigningAlgorithm::Es256,
                _ => return Err(KernelError::Internal),
            },
            status: key_status(&self.status)?,
            public_jwk: self.public_jwk,
            not_before: timestamp(self.not_before),
            sign_until: self.sign_until.map(timestamp),
            verify_until: self.verify_until.map(timestamp),
            created_at: timestamp(self.created_at),
        })
    }
}

fn key_status(value: &str) -> Result<SigningKeyStatus, KernelError> {
    match value {
        "staged" => Ok(SigningKeyStatus::Staged),
        "active" => Ok(SigningKeyStatus::Active),
        "retiring" => Ok(SigningKeyStatus::Retiring),
        "retired" => Ok(SigningKeyStatus::Retired),
        _ => Err(KernelError::Internal),
    }
}

async fn list_signing_keys(
    State(state): State<AppState>,
    Path(realm_id): Path<String>,
    Query(query): Query<CollectionQuery>,
) -> Result<Json<Page<SigningKeyMetadata>>, KernelError> {
    let limit = page_limit(query.limit)?;
    let status = match query.status.as_deref() {
        None => None,
        Some("staged" | "active" | "retiring" | "retired") => query.status,
        Some(_) => {
            return Err(KernelError::field_validation(
                "status",
                "status must be staged, active, retiring, or retired",
            ));
        }
    };
    let (cursor_time, cursor_id) = decode_cursor(query.cursor.as_deref())?;
    let mut rows = sqlx::query_as::<_, SigningKeyRow>(
        "SELECT id, realm_id, kid, algorithm, status, public_jwk, not_before,
                sign_until, verify_until, created_at FROM signing_keys
         WHERE realm_id = $1 AND ($2::TEXT IS NULL OR status = $2)
           AND ($3::TIMESTAMPTZ IS NULL OR (created_at, id) > ($3, $4))
         ORDER BY created_at, id LIMIT $5",
    )
    .bind(realm_id)
    .bind(status)
    .bind(cursor_time)
    .bind(cursor_id)
    .bind(limit + 1)
    .fetch_all(state.db())
    .await?;
    let next_cursor = take_next_cursor(&mut rows, limit, |row| (row.created_at, row.id.clone()))?;
    Ok(Json(Page {
        items: rows
            .into_iter()
            .map(SigningKeyRow::into_model)
            .collect::<Result<_, _>>()?,
        next_cursor,
    }))
}

async fn get_signing_key(
    State(state): State<AppState>,
    Path((realm_id, key_id)): Path<(String, String)>,
) -> Result<Json<SigningKeyMetadata>, KernelError> {
    let row = sqlx::query_as::<_, SigningKeyRow>(
        "SELECT id, realm_id, kid, algorithm, status, public_jwk, not_before,
                sign_until, verify_until, created_at FROM signing_keys
         WHERE realm_id = $1 AND id = $2",
    )
    .bind(realm_id)
    .bind(key_id)
    .fetch_optional(state.db())
    .await?
    .ok_or_else(|| KernelError::not_found("signing key"))?;
    Ok(Json(row.into_model()?))
}

#[derive(FromRow)]
struct AuditRow {
    id: String,
    realm_id: String,
    event_type: String,
    object_type: String,
    object_id: String,
    outcome: String,
    request_id: Option<String>,
    trace_id: Option<String>,
    actor_operator_id: Option<String>,
    actor_session_id: Option<String>,
    actor_client_id: Option<String>,
    correlation_id: Option<String>,
    metadata: Value,
    occurred_at: DateTime<Utc>,
}

impl AuditRow {
    fn into_model(self) -> AuditEventRecord {
        AuditEventRecord {
            id: self.id,
            realm_id: self.realm_id,
            event_type: self.event_type,
            object_type: self.object_type,
            object_id: self.object_id,
            outcome: self.outcome,
            request_id: self.request_id,
            trace_id: self.trace_id,
            actor_operator_id: self.actor_operator_id,
            actor_session_id: self.actor_session_id,
            actor_client_id: self.actor_client_id,
            correlation_id: self.correlation_id,
            metadata: self.metadata,
            occurred_at: timestamp(self.occurred_at),
        }
    }
}

async fn get_audit_event(
    State(state): State<AppState>,
    Path((realm_id, audit_event_id)): Path<(String, String)>,
) -> Result<Json<AuditEventRecord>, KernelError> {
    let row = sqlx::query_as::<_, AuditRow>(
        "SELECT id, realm_id, event_type, object_type, object_id, outcome,
                request_id, trace_id, actor_operator_id, actor_session_id,
                actor_client_id, correlation_id, metadata, occurred_at FROM audit_events
         WHERE realm_id = $1 AND id = $2",
    )
    .bind(realm_id)
    .bind(audit_event_id)
    .fetch_optional(state.db())
    .await?
    .ok_or_else(|| KernelError::not_found("audit event"))?;
    Ok(Json(row.into_model()))
}

async fn list_audit_events(
    State(state): State<AppState>,
    Path(realm_id): Path<String>,
    Query(query): Query<AuditEventQuery>,
) -> Result<Json<Page<AuditEventRecord>>, KernelError> {
    let limit = page_limit(query.limit)?;
    let (cursor_time, cursor_id) = decode_cursor(query.cursor.as_deref())?;
    let from = parse_time("from", query.from.as_deref())?;
    let until = parse_time("until", query.until.as_deref())?;
    if from.zip(until).is_some_and(|(from, until)| from > until) {
        return Err(KernelError::field_validation(
            "from",
            "from must not be after until",
        ));
    }
    let event_type = bounded_filter("event_type", query.event_type, 100)?;
    let object_type = bounded_filter("object_type", query.object_type, 64)?;
    let object_id = bounded_filter("object_id", query.object_id, 128)?;
    let request_id = bounded_filter("request_id", query.request_id, 128)?;
    let trace_id = bounded_filter("trace_id", query.trace_id, 128)?;
    let mut rows = sqlx::query_as::<_, AuditRow>(
        "SELECT id, realm_id, event_type, object_type, object_id, outcome,
                request_id, trace_id, actor_operator_id, actor_session_id,
                actor_client_id, correlation_id, metadata, occurred_at FROM audit_events
         WHERE realm_id = $1
           AND ($2::TEXT IS NULL OR event_type = $2)
           AND ($3::TEXT IS NULL OR object_type = $3)
           AND ($4::TEXT IS NULL OR object_id = $4)
           AND ($5::TEXT IS NULL OR outcome = $5)
           AND ($6::TEXT IS NULL OR request_id = $6)
           AND ($7::TEXT IS NULL OR trace_id = $7)
           AND ($8::TIMESTAMPTZ IS NULL OR occurred_at >= $8)
           AND ($9::TIMESTAMPTZ IS NULL OR occurred_at <= $9)
           AND ($10::TIMESTAMPTZ IS NULL OR (occurred_at, id) < ($10, $11))
         ORDER BY occurred_at DESC, id DESC LIMIT $12",
    )
    .bind(realm_id)
    .bind(event_type)
    .bind(object_type)
    .bind(object_id)
    .bind(validate_outcome(query.outcome)?)
    .bind(request_id)
    .bind(trace_id)
    .bind(from)
    .bind(until)
    .bind(cursor_time)
    .bind(cursor_id)
    .bind(limit + 1)
    .fetch_all(state.db())
    .await?;
    let next_cursor = take_next_cursor(&mut rows, limit, |row| (row.occurred_at, row.id.clone()))?;
    Ok(Json(Page {
        items: rows.into_iter().map(AuditRow::into_model).collect(),
        next_cursor,
    }))
}

fn bounded_filter(
    field: &str,
    value: Option<String>,
    max_len: usize,
) -> Result<Option<String>, KernelError> {
    match value {
        Some(value) if value.is_empty() || value.len() > max_len => Err(
            KernelError::field_validation(field, format!("{field} has an invalid length")),
        ),
        value => Ok(value),
    }
}

fn validate_outcome(value: Option<String>) -> Result<Option<String>, KernelError> {
    match value.as_deref() {
        None => Ok(None),
        Some("success" | "failure" | "deny") => Ok(value),
        Some(_) => Err(KernelError::field_validation(
            "outcome",
            "outcome must be success, failure, or deny",
        )),
    }
}

fn parse_time(field: &str, value: Option<&str>) -> Result<Option<DateTime<Utc>>, KernelError> {
    value
        .map(|value| {
            DateTime::parse_from_rfc3339(value)
                .map(|value| value.with_timezone(&Utc))
                .map_err(|_| KernelError::field_validation(field, "timestamp must be RFC 3339"))
        })
        .transpose()
}

fn take_next_cursor<T>(
    rows: &mut Vec<T>,
    limit: i64,
    key: impl Fn(&T) -> (DateTime<Utc>, String),
) -> Result<Option<String>, KernelError> {
    if rows.len() as i64 <= limit {
        return Ok(None);
    }
    rows.pop();
    let (timestamp, id) = key(rows.last().expect("a positive page limit leaves a row"));
    encode_cursor(timestamp, id).map(Some)
}

#[cfg(test)]
mod tests {
    use super::{decode_cursor, encode_cursor, page_limit};
    use chrono::Utc;

    #[test]
    fn cursor_round_trips_and_invalid_input_fails_closed() {
        let now = Utc::now();
        let encoded = encode_cursor(now, "rlm_example".into()).unwrap();
        let (decoded, id) = decode_cursor(Some(&encoded)).unwrap();
        assert_eq!(decoded.unwrap().timestamp_millis(), now.timestamp_millis());
        assert_eq!(id.as_deref(), Some("rlm_example"));
        assert!(decode_cursor(Some("not-a-cursor")).is_err());
    }

    #[test]
    fn page_limits_are_bounded() {
        assert_eq!(page_limit(None).unwrap(), 25);
        assert!(page_limit(Some(0)).is_err());
        assert!(page_limit(Some(101)).is_err());
    }
}
