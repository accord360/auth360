use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{delete, get, patch, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use shared::{
    CreateUserIdentifierRequest, CreateUserRequest, Page, PasswordCredentialStatus,
    PasswordCredentialSummary, PrincipalKind, PrincipalStatus, RemoveUserIdentifierRequest,
    RevokeUserCredentialRequest, SetUserPasswordRequest, UpdateUserIdentifierRequest,
    UpdateUserRequest, UserCollectionQuery, UserDetail, UserIdentifierKind, UserIdentifierSummary,
    UserLifecycleRequest, UserSummary,
};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    AppState,
    audit::{self, AuditEvent, AuditMetadata},
    domain::{new_id, normalize_email, validate_name, validate_user_id},
    error::KernelError,
    operator::{ManagementContext, require_permission_in_transaction},
    password,
};

const DEFAULT_LIMIT: i64 = 25;
const MAX_LIMIT: i64 = 100;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/realms/{realm_id}/users",
            get(list_users).post(create_user),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}",
            get(get_user).patch(update_user),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/disable",
            post(disable_user),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/enable",
            post(enable_user),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/identifiers",
            post(add_identifier),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/identifiers/{identifier_id}",
            patch(update_identifier).delete(remove_identifier),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/credentials",
            get(list_credentials),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/password",
            post(set_password),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/credentials/{credential_id}",
            delete(revoke_credential),
        )
}

fn timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn status(value: &str) -> Result<PrincipalStatus, KernelError> {
    match value {
        "active" => Ok(PrincipalStatus::Active),
        "disabled" => Ok(PrincipalStatus::Disabled),
        _ => Err(KernelError::Internal),
    }
}

fn credential_status(value: &str) -> Result<PasswordCredentialStatus, KernelError> {
    match value {
        "active" => Ok(PasswordCredentialStatus::Active),
        "revoked" => Ok(PasswordCredentialStatus::Revoked),
        _ => Err(KernelError::Internal),
    }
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CursorValue {
    timestamp: String,
    id: String,
}

fn encode_cursor(created_at: DateTime<Utc>, id: String) -> Result<String, KernelError> {
    let bytes = serde_json::to_vec(&CursorValue {
        timestamp: created_at.to_rfc3339(),
        id,
    })
    .map_err(|_| KernelError::Internal)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn decode_cursor(
    cursor: Option<&str>,
) -> Result<(Option<DateTime<Utc>>, Option<String>), KernelError> {
    let Some(cursor) = cursor else {
        return Ok((None, None));
    };
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| KernelError::field_validation("cursor", "cursor is invalid"))?;
    let cursor: CursorValue = serde_json::from_slice(&bytes)
        .map_err(|_| KernelError::field_validation("cursor", "cursor is invalid"))?;
    let created_at = DateTime::parse_from_rfc3339(&cursor.timestamp)
        .map_err(|_| KernelError::field_validation("cursor", "cursor is invalid"))?
        .with_timezone(&Utc);
    validate_user_id(&cursor.id)
        .map_err(|_| KernelError::field_validation("cursor", "cursor is invalid"))?;
    Ok((Some(created_at), Some(cursor.id)))
}

#[derive(FromRow)]
struct IdentifierRow {
    id: String,
    kind: String,
    value: String,
    is_primary: bool,
    verified_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    disabled_at: Option<DateTime<Utc>>,
}

impl IdentifierRow {
    fn into_model(self) -> Result<UserIdentifierSummary, KernelError> {
        Ok(UserIdentifierSummary {
            id: self.id,
            kind: match self.kind.as_str() {
                "email" => UserIdentifierKind::Email,
                _ => return Err(KernelError::Internal),
            },
            value: self.value,
            is_primary: self.is_primary,
            verified_at: self.verified_at.map(timestamp),
            created_at: timestamp(self.created_at),
            updated_at: timestamp(self.updated_at),
            disabled_at: self.disabled_at.map(timestamp),
        })
    }
}

#[derive(FromRow)]
struct UserRow {
    id: String,
    realm_id: String,
    display_name: String,
    status: String,
    revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl UserRow {
    fn into_detail(
        self,
        identifiers: Vec<UserIdentifierSummary>,
    ) -> Result<UserDetail, KernelError> {
        Ok(UserDetail {
            id: self.id,
            realm_id: self.realm_id,
            kind: PrincipalKind::User,
            display_name: self.display_name,
            identifiers,
            status: status(&self.status)?,
            revision: self.revision,
            created_at: timestamp(self.created_at),
            updated_at: timestamp(self.updated_at),
        })
    }
}

#[derive(FromRow)]
struct UserSummaryRow {
    id: String,
    realm_id: String,
    display_name: String,
    status: String,
    revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    identifier_id: String,
    identifier_value: String,
    identifier_verified_at: Option<DateTime<Utc>>,
    identifier_created_at: DateTime<Utc>,
    identifier_updated_at: DateTime<Utc>,
}

impl UserSummaryRow {
    fn into_model(self) -> Result<UserSummary, KernelError> {
        Ok(UserSummary {
            id: self.id,
            realm_id: self.realm_id,
            kind: PrincipalKind::User,
            display_name: self.display_name,
            primary_identifier: UserIdentifierSummary {
                id: self.identifier_id,
                kind: UserIdentifierKind::Email,
                value: self.identifier_value,
                is_primary: true,
                verified_at: self.identifier_verified_at.map(timestamp),
                created_at: timestamp(self.identifier_created_at),
                updated_at: timestamp(self.identifier_updated_at),
                disabled_at: None,
            },
            status: status(&self.status)?,
            revision: self.revision,
            created_at: timestamp(self.created_at),
            updated_at: timestamp(self.updated_at),
        })
    }
}

#[derive(FromRow)]
struct CredentialRow {
    id: String,
    principal_id: String,
    status: String,
    created_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
}

impl CredentialRow {
    fn into_model(self) -> Result<PasswordCredentialSummary, KernelError> {
        Ok(PasswordCredentialSummary {
            id: self.id,
            user_id: self.principal_id,
            status: credential_status(&self.status)?,
            created_at: timestamp(self.created_at),
            last_used_at: self.last_used_at.map(timestamp),
            revoked_at: self.revoked_at.map(timestamp),
        })
    }
}

fn identity_write_error(error: sqlx::Error) -> KernelError {
    if let sqlx::Error::Database(database) = &error {
        match database.constraint() {
            Some("user_identifiers_active_value_uq") => {
                return KernelError::conflict("email identifier already exists in this Realm");
            }
            Some("user_identifiers_active_primary_uq") => {
                return KernelError::conflict("User already has a primary identifier");
            }
            Some("user_password_credentials_one_active_uq") => {
                return KernelError::conflict("User already has an active password credential");
            }
            _ => {}
        }
        if database.code().as_deref() == Some("23503") {
            return KernelError::not_found("user");
        }
        if database.code().as_deref() == Some("23514") {
            return KernelError::validation("request violates an identity security constraint");
        }
    }
    tracing::error!(%error, "Realm identity database write failed");
    KernelError::Internal
}

async fn require_active_realm(
    transaction: &mut Transaction<'_, Postgres>,
    realm_id: &str,
) -> Result<(), KernelError> {
    let active: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realms WHERE id=$1 AND status='active')")
            .bind(realm_id)
            .fetch_one(&mut **transaction)
            .await?;
    if active {
        Ok(())
    } else {
        Err(KernelError::not_found("realm"))
    }
}

async fn lock_user(
    transaction: &mut Transaction<'_, Postgres>,
    realm_id: &str,
    user_id: &str,
    expected_revision: i64,
) -> Result<UserRow, KernelError> {
    validate_user_id(user_id)?;
    let row = sqlx::query_as::<_, UserRow>(
        "SELECT p.id, p.realm_id, u.display_name, p.status, p.revision,
                p.created_at, p.updated_at
         FROM principals p
         JOIN users u ON u.realm_id=p.realm_id AND u.principal_id=p.id
         WHERE p.realm_id=$1 AND p.id=$2 AND p.kind='user'
         FOR UPDATE OF p, u",
    )
    .bind(realm_id)
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("user"))?;
    if row.revision != expected_revision {
        return Err(KernelError::revision_conflict(
            "User revision does not match",
            row.revision,
        ));
    }
    Ok(row)
}

async fn load_detail_from_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    realm_id: &str,
    user_id: &str,
) -> Result<UserDetail, KernelError> {
    let row = sqlx::query_as::<_, UserRow>(
        "SELECT p.id, p.realm_id, u.display_name, p.status, p.revision,
                p.created_at, p.updated_at
         FROM principals p
         JOIN users u ON u.realm_id=p.realm_id AND u.principal_id=p.id
         WHERE p.realm_id=$1 AND p.id=$2 AND p.kind='user'",
    )
    .bind(realm_id)
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("user"))?;
    let identifiers = sqlx::query_as::<_, IdentifierRow>(
        "SELECT id, kind, value, is_primary, verified_at, created_at, updated_at, disabled_at
         FROM user_identifiers
         WHERE realm_id=$1 AND principal_id=$2
         ORDER BY disabled_at NULLS FIRST, is_primary DESC, created_at, id",
    )
    .bind(realm_id)
    .bind(user_id)
    .fetch_all(&mut **transaction)
    .await?
    .into_iter()
    .map(IdentifierRow::into_model)
    .collect::<Result<Vec<_>, _>>()?;
    row.into_detail(identifiers)
}

async fn list_users(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path(realm_id): Path<String>,
    Query(query): Query<UserCollectionQuery>,
) -> Result<Json<Page<UserSummary>>, KernelError> {
    let limit = page_limit(query.limit)?;
    let email = query
        .email
        .as_deref()
        .map(normalize_email)
        .transpose()?
        .map(|(_, normalized)| normalized);
    let status = query.status.map(|value| match value {
        PrincipalStatus::Active => "active",
        PrincipalStatus::Disabled => "disabled",
    });
    let (cursor_time, cursor_id) = decode_cursor(query.cursor.as_deref())?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "user_read", Some(&realm_id))
        .await?;
    require_active_realm(&mut transaction, &realm_id).await?;
    let mut rows = sqlx::query_as::<_, UserSummaryRow>(
        "SELECT p.id, p.realm_id, u.display_name, p.status, p.revision,
                p.created_at, p.updated_at,
                i.id AS identifier_id, i.value AS identifier_value,
                i.verified_at AS identifier_verified_at,
                i.created_at AS identifier_created_at,
                i.updated_at AS identifier_updated_at
         FROM principals p
         JOIN users u ON u.realm_id=p.realm_id AND u.principal_id=p.id
         JOIN user_identifiers i ON i.realm_id=p.realm_id AND i.principal_id=p.id
              AND i.disabled_at IS NULL AND i.is_primary
         WHERE p.realm_id=$1 AND p.kind='user'
           AND ($2::TEXT IS NULL OR p.status=$2)
           AND ($3::TEXT IS NULL OR EXISTS(
                SELECT 1 FROM user_identifiers f
                WHERE f.realm_id=p.realm_id AND f.principal_id=p.id
                  AND f.kind='email' AND f.disabled_at IS NULL AND f.normalized_value=$3))
           AND ($4::TIMESTAMPTZ IS NULL OR (p.created_at, p.id) > ($4, $5))
         ORDER BY p.created_at, p.id LIMIT $6",
    )
    .bind(&realm_id)
    .bind(status)
    .bind(email)
    .bind(cursor_time)
    .bind(cursor_id)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await?;
    let next_cursor = if rows.len() as i64 > limit {
        rows.pop();
        rows.last()
            .map(|row| encode_cursor(row.created_at, row.id.clone()))
            .transpose()?
    } else {
        None
    };
    let page = Page {
        items: rows
            .into_iter()
            .map(UserSummaryRow::into_model)
            .collect::<Result<_, _>>()?,
        next_cursor,
    };
    transaction.rollback().await?;
    tracing::info!(
        realm_id,
        operation = "user.list",
        correlation_id = context.correlation_id.as_deref().unwrap_or(""),
        result = "success",
        "User management read completed"
    );
    Ok(Json(page))
}

async fn create_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path(realm_id): Path<String>,
    Json(input): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<UserDetail>), KernelError> {
    let display_name = validate_name(&input.display_name)?;
    let (email, normalized_email) = normalize_email(&input.email)?;
    let user_id = new_id("usr");
    let identifier_id = new_id("uid");
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "user_manage", Some(&realm_id))
        .await?;
    if input.initial_password.is_some() {
        require_permission_in_transaction(
            &mut transaction,
            &context,
            "user_credentials_manage",
            Some(&realm_id),
        )
        .await?;
    }
    require_active_realm(&mut transaction, &realm_id).await?;
    let password_hash = input
        .initial_password
        .as_ref()
        .map(|secret| {
            let pepper = state
                .security()
                .user_credential_pepper
                .as_ref()
                .ok_or_else(|| {
                    KernelError::configuration("User credential pepper is unavailable")
                })?;
            password::hash(&state, &secret.0, pepper)
        })
        .transpose()?;
    sqlx::query("INSERT INTO principals(id,realm_id,kind) VALUES($1,$2,'user')")
        .bind(&user_id)
        .bind(&realm_id)
        .execute(&mut *transaction)
        .await
        .map_err(identity_write_error)?;
    sqlx::query("INSERT INTO users(principal_id,realm_id,principal_kind,display_name) VALUES($1,$2,'user',$3)")
        .bind(&user_id)
        .bind(&realm_id)
        .bind(&display_name)
        .execute(&mut *transaction)
        .await
        .map_err(identity_write_error)?;
    sqlx::query(
        "INSERT INTO user_identifiers(id,realm_id,principal_id,kind,value,normalized_value,is_primary)
         VALUES($1,$2,$3,'email',$4,$5,TRUE)",
    )
    .bind(&identifier_id)
    .bind(&realm_id)
    .bind(&user_id)
    .bind(&email)
    .bind(&normalized_email)
    .execute(&mut *transaction)
    .await
    .map_err(identity_write_error)?;
    if let Some(password_hash) = password_hash {
        let credential_id = new_id("upc");
        sqlx::query(
            "INSERT INTO user_password_credentials(id,realm_id,principal_id,password_hash)
             VALUES($1,$2,$3,$4)",
        )
        .bind(&credential_id)
        .bind(&realm_id)
        .bind(&user_id)
        .bind(password_hash)
        .execute(&mut *transaction)
        .await
        .map_err(identity_write_error)?;
        append_audit(
            &mut transaction,
            &context,
            &realm_id,
            &user_id,
            "user.password.set",
            AuditMetadata {
                related_id: Some(credential_id),
                revision: Some(1),
                ..Default::default()
            },
        )
        .await?;
    }
    append_audit(
        &mut transaction,
        &context,
        &realm_id,
        &user_id,
        "user.created",
        AuditMetadata {
            name: Some(display_name),
            status: Some("active".into()),
            kind: Some("user".into()),
            related_id: Some(identifier_id),
            revision: Some(1),
            ..Default::default()
        },
    )
    .await?;
    let model = load_detail_from_transaction(&mut transaction, &realm_id, &user_id).await?;
    transaction.commit().await.map_err(identity_write_error)?;
    tracing::info!(realm_id, user_id, operation = "user.create", "User created");
    Ok((StatusCode::CREATED, Json(model)))
}

async fn get_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id)): Path<(String, String)>,
) -> Result<Json<UserDetail>, KernelError> {
    validate_user_id(&user_id)?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "user_read", Some(&realm_id))
        .await?;
    require_active_realm(&mut transaction, &realm_id).await?;
    let model = load_detail_from_transaction(&mut transaction, &realm_id, &user_id).await?;
    transaction.rollback().await?;
    tracing::info!(
        realm_id,
        user_id,
        operation = "user.read",
        correlation_id = context.correlation_id.as_deref().unwrap_or(""),
        result = "success",
        "User management read completed"
    );
    Ok(Json(model))
}

async fn update_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id)): Path<(String, String)>,
    Json(input): Json<UpdateUserRequest>,
) -> Result<Json<UserDetail>, KernelError> {
    let display_name = validate_name(&input.display_name)?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "user_manage", Some(&realm_id))
        .await?;
    require_active_realm(&mut transaction, &realm_id).await?;
    lock_user(
        &mut transaction,
        &realm_id,
        &user_id,
        input.expected_revision,
    )
    .await?;
    sqlx::query("UPDATE users SET display_name=$3 WHERE realm_id=$1 AND principal_id=$2")
        .bind(&realm_id)
        .bind(&user_id)
        .bind(&display_name)
        .execute(&mut *transaction)
        .await
        .map_err(identity_write_error)?;
    let revision = advance_revision(&mut transaction, &realm_id, &user_id).await?;
    append_audit(
        &mut transaction,
        &context,
        &realm_id,
        &user_id,
        "user.updated",
        AuditMetadata {
            name: Some(display_name),
            revision: Some(revision),
            ..Default::default()
        },
    )
    .await?;
    let model = load_detail_from_transaction(&mut transaction, &realm_id, &user_id).await?;
    transaction.commit().await.map_err(identity_write_error)?;
    Ok(Json(model))
}

async fn disable_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id)): Path<(String, String)>,
    Json(input): Json<UserLifecycleRequest>,
) -> Result<Json<UserDetail>, KernelError> {
    transition_user(state, context, realm_id, user_id, input, "disabled").await
}

async fn enable_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id)): Path<(String, String)>,
    Json(input): Json<UserLifecycleRequest>,
) -> Result<Json<UserDetail>, KernelError> {
    transition_user(state, context, realm_id, user_id, input, "active").await
}

async fn transition_user(
    state: AppState,
    context: ManagementContext,
    realm_id: String,
    user_id: String,
    input: UserLifecycleRequest,
    target: &'static str,
) -> Result<Json<UserDetail>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "user_manage", Some(&realm_id))
        .await?;
    require_active_realm(&mut transaction, &realm_id).await?;
    let current = lock_user(
        &mut transaction,
        &realm_id,
        &user_id,
        input.expected_revision,
    )
    .await?;
    if current.status == target {
        return Err(KernelError::revision_conflict(
            "User is already in the requested lifecycle state",
            current.revision,
        ));
    }
    let revision: i64 = sqlx::query_scalar(
        "UPDATE principals SET status=$3, disabled_at=CASE WHEN $3='disabled' THEN NOW() ELSE NULL END,
                revision=revision+1, security_revision=security_revision+1, updated_at=NOW()
         WHERE realm_id=$1 AND id=$2 RETURNING revision",
    )
    .bind(&realm_id)
    .bind(&user_id)
    .bind(target)
    .fetch_one(&mut *transaction)
    .await
    .map_err(identity_write_error)?;
    let event_type = if target == "disabled" {
        "user.disabled"
    } else {
        "user.enabled"
    };
    append_audit(
        &mut transaction,
        &context,
        &realm_id,
        &user_id,
        event_type,
        AuditMetadata {
            status: Some(target.into()),
            revision: Some(revision),
            ..Default::default()
        },
    )
    .await?;
    let model = load_detail_from_transaction(&mut transaction, &realm_id, &user_id).await?;
    transaction.commit().await.map_err(identity_write_error)?;
    Ok(Json(model))
}

async fn add_identifier(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id)): Path<(String, String)>,
    Json(input): Json<CreateUserIdentifierRequest>,
) -> Result<(StatusCode, Json<UserDetail>), KernelError> {
    let (value, normalized) = normalize_email(&input.value)?;
    let identifier_id = new_id("uid");
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "user_manage", Some(&realm_id))
        .await?;
    require_active_realm(&mut transaction, &realm_id).await?;
    lock_user(
        &mut transaction,
        &realm_id,
        &user_id,
        input.expected_revision,
    )
    .await?;
    if input.make_primary {
        sqlx::query(
            "UPDATE user_identifiers SET is_primary=FALSE,updated_at=NOW()
             WHERE realm_id=$1 AND principal_id=$2 AND disabled_at IS NULL AND is_primary",
        )
        .bind(&realm_id)
        .bind(&user_id)
        .execute(&mut *transaction)
        .await?;
    }
    sqlx::query(
        "INSERT INTO user_identifiers(id,realm_id,principal_id,kind,value,normalized_value,is_primary)
         VALUES($1,$2,$3,'email',$4,$5,$6)",
    )
    .bind(&identifier_id)
    .bind(&realm_id)
    .bind(&user_id)
    .bind(value)
    .bind(normalized)
    .bind(input.make_primary)
    .execute(&mut *transaction)
    .await
    .map_err(identity_write_error)?;
    let revision = advance_revision(&mut transaction, &realm_id, &user_id).await?;
    advance_security_revision(&mut transaction, &realm_id, &user_id).await?;
    append_audit(
        &mut transaction,
        &context,
        &realm_id,
        &user_id,
        "user.identifier.added",
        AuditMetadata {
            related_id: Some(identifier_id),
            kind: Some("email".into()),
            revision: Some(revision),
            ..Default::default()
        },
    )
    .await?;
    let model = load_detail_from_transaction(&mut transaction, &realm_id, &user_id).await?;
    transaction.commit().await.map_err(identity_write_error)?;
    Ok((StatusCode::CREATED, Json(model)))
}

async fn update_identifier(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id, identifier_id)): Path<(String, String, String)>,
    Json(input): Json<UpdateUserIdentifierRequest>,
) -> Result<Json<UserDetail>, KernelError> {
    if input.value.is_none() && !input.make_primary {
        return Err(KernelError::validation(
            "identifier update has no requested change",
        ));
    }
    let normalized = input.value.as_deref().map(normalize_email).transpose()?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "user_manage", Some(&realm_id))
        .await?;
    require_active_realm(&mut transaction, &realm_id).await?;
    lock_user(
        &mut transaction,
        &realm_id,
        &user_id,
        input.expected_revision,
    )
    .await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM user_identifiers
         WHERE realm_id=$1 AND principal_id=$2 AND id=$3 AND disabled_at IS NULL FOR UPDATE)",
    )
    .bind(&realm_id)
    .bind(&user_id)
    .bind(&identifier_id)
    .fetch_one(&mut *transaction)
    .await?;
    if !exists {
        return Err(KernelError::not_found("user identifier"));
    }
    if input.make_primary {
        sqlx::query(
            "UPDATE user_identifiers SET is_primary=FALSE,updated_at=NOW()
             WHERE realm_id=$1 AND principal_id=$2 AND disabled_at IS NULL AND is_primary",
        )
        .bind(&realm_id)
        .bind(&user_id)
        .execute(&mut *transaction)
        .await?;
    }
    if let Some((value, normalized)) = normalized {
        sqlx::query(
            "UPDATE user_identifiers SET value=$4,normalized_value=$5,
                    is_primary=CASE WHEN $6 THEN TRUE ELSE is_primary END,updated_at=NOW()
             WHERE realm_id=$1 AND principal_id=$2 AND id=$3 AND disabled_at IS NULL",
        )
        .bind(&realm_id)
        .bind(&user_id)
        .bind(&identifier_id)
        .bind(value)
        .bind(normalized)
        .bind(input.make_primary)
        .execute(&mut *transaction)
        .await
        .map_err(identity_write_error)?;
    } else {
        sqlx::query(
            "UPDATE user_identifiers SET is_primary=TRUE,updated_at=NOW()
             WHERE realm_id=$1 AND principal_id=$2 AND id=$3 AND disabled_at IS NULL",
        )
        .bind(&realm_id)
        .bind(&user_id)
        .bind(&identifier_id)
        .execute(&mut *transaction)
        .await?;
    }
    let revision = advance_revision(&mut transaction, &realm_id, &user_id).await?;
    advance_security_revision(&mut transaction, &realm_id, &user_id).await?;
    let event_type = if input.make_primary {
        "user.identifier.primary_changed"
    } else {
        "user.identifier.updated"
    };
    append_audit(
        &mut transaction,
        &context,
        &realm_id,
        &user_id,
        event_type,
        AuditMetadata {
            related_id: Some(identifier_id),
            kind: Some("email".into()),
            revision: Some(revision),
            ..Default::default()
        },
    )
    .await?;
    let model = load_detail_from_transaction(&mut transaction, &realm_id, &user_id).await?;
    transaction.commit().await.map_err(identity_write_error)?;
    Ok(Json(model))
}

async fn remove_identifier(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id, identifier_id)): Path<(String, String, String)>,
    Json(input): Json<RemoveUserIdentifierRequest>,
) -> Result<Json<UserDetail>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "user_manage", Some(&realm_id))
        .await?;
    require_active_realm(&mut transaction, &realm_id).await?;
    lock_user(
        &mut transaction,
        &realm_id,
        &user_id,
        input.expected_revision,
    )
    .await?;
    let is_primary: Option<bool> = sqlx::query_scalar(
        "SELECT is_primary FROM user_identifiers
         WHERE realm_id=$1 AND principal_id=$2 AND id=$3 AND disabled_at IS NULL FOR UPDATE",
    )
    .bind(&realm_id)
    .bind(&user_id)
    .bind(&identifier_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let is_primary = is_primary.ok_or_else(|| KernelError::not_found("user identifier"))?;
    if is_primary {
        return Err(KernelError::conflict(
            "promote another identifier before removing the primary",
        ));
    }
    sqlx::query(
        "UPDATE user_identifiers SET disabled_at=NOW(),is_primary=FALSE,updated_at=NOW()
         WHERE realm_id=$1 AND principal_id=$2 AND id=$3",
    )
    .bind(&realm_id)
    .bind(&user_id)
    .bind(&identifier_id)
    .execute(&mut *transaction)
    .await?;
    let revision = advance_revision(&mut transaction, &realm_id, &user_id).await?;
    advance_security_revision(&mut transaction, &realm_id, &user_id).await?;
    append_audit(
        &mut transaction,
        &context,
        &realm_id,
        &user_id,
        "user.identifier.removed",
        AuditMetadata {
            related_id: Some(identifier_id),
            kind: Some("email".into()),
            revision: Some(revision),
            ..Default::default()
        },
    )
    .await?;
    let model = load_detail_from_transaction(&mut transaction, &realm_id, &user_id).await?;
    transaction.commit().await.map_err(identity_write_error)?;
    Ok(Json(model))
}

async fn list_credentials(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id)): Path<(String, String)>,
) -> Result<Json<Vec<PasswordCredentialSummary>>, KernelError> {
    validate_user_id(&user_id)?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(
        &mut transaction,
        &context,
        "user_credentials_manage",
        Some(&realm_id),
    )
    .await?;
    require_active_realm(&mut transaction, &realm_id).await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=$1 AND principal_id=$2)",
    )
    .bind(&realm_id)
    .bind(&user_id)
    .fetch_one(&mut *transaction)
    .await?;
    if !exists {
        return Err(KernelError::not_found("user"));
    }
    let rows = sqlx::query_as::<_, CredentialRow>(
        "SELECT id,principal_id,status,created_at,last_used_at,revoked_at
         FROM user_password_credentials WHERE realm_id=$1 AND principal_id=$2
         ORDER BY created_at DESC,id DESC",
    )
    .bind(&realm_id)
    .bind(&user_id)
    .fetch_all(&mut *transaction)
    .await?;
    let credentials = rows
        .into_iter()
        .map(CredentialRow::into_model)
        .collect::<Result<_, _>>()?;
    transaction.rollback().await?;
    tracing::info!(
        realm_id,
        user_id,
        operation = "user.credentials.list",
        correlation_id = context.correlation_id.as_deref().unwrap_or(""),
        result = "success",
        "User credential metadata read completed"
    );
    Ok(Json(credentials))
}

async fn set_password(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id)): Path<(String, String)>,
    Json(input): Json<SetUserPasswordRequest>,
) -> Result<Json<PasswordCredentialSummary>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(
        &mut transaction,
        &context,
        "user_credentials_manage",
        Some(&realm_id),
    )
    .await?;
    require_active_realm(&mut transaction, &realm_id).await?;
    lock_user(
        &mut transaction,
        &realm_id,
        &user_id,
        input.expected_revision,
    )
    .await?;
    let pepper = state
        .security()
        .user_credential_pepper
        .as_ref()
        .ok_or_else(|| KernelError::configuration("User credential pepper is unavailable"))?;
    let password_hash = password::hash(&state, &input.password.0, pepper)?;
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT id FROM user_password_credentials
         WHERE realm_id=$1 AND principal_id=$2 AND status='active' AND revoked_at IS NULL
         FOR UPDATE",
    )
    .bind(&realm_id)
    .bind(&user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(existing_id) = &existing {
        sqlx::query(
            "UPDATE user_password_credentials SET status='revoked',revoked_at=NOW()
             WHERE realm_id=$1 AND principal_id=$2 AND id=$3",
        )
        .bind(&realm_id)
        .bind(&user_id)
        .bind(existing_id)
        .execute(&mut *transaction)
        .await?;
    }
    let credential_id = new_id("upc");
    let row = sqlx::query_as::<_, CredentialRow>(
        "INSERT INTO user_password_credentials(id,realm_id,principal_id,password_hash)
         VALUES($1,$2,$3,$4)
         RETURNING id,principal_id,status,created_at,last_used_at,revoked_at",
    )
    .bind(&credential_id)
    .bind(&realm_id)
    .bind(&user_id)
    .bind(password_hash)
    .fetch_one(&mut *transaction)
    .await
    .map_err(identity_write_error)?;
    let revision = advance_revision(&mut transaction, &realm_id, &user_id).await?;
    advance_security_revision(&mut transaction, &realm_id, &user_id).await?;
    append_audit(
        &mut transaction,
        &context,
        &realm_id,
        &user_id,
        if existing.is_some() {
            "user.password.replaced"
        } else {
            "user.password.set"
        },
        AuditMetadata {
            related_id: Some(credential_id),
            revision: Some(revision),
            ..Default::default()
        },
    )
    .await?;
    transaction.commit().await.map_err(identity_write_error)?;
    Ok(Json(row.into_model()?))
}

async fn revoke_credential(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path((realm_id, user_id, credential_id)): Path<(String, String, String)>,
    Json(input): Json<RevokeUserCredentialRequest>,
) -> Result<Json<PasswordCredentialSummary>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(
        &mut transaction,
        &context,
        "user_credentials_manage",
        Some(&realm_id),
    )
    .await?;
    require_active_realm(&mut transaction, &realm_id).await?;
    lock_user(
        &mut transaction,
        &realm_id,
        &user_id,
        input.expected_revision,
    )
    .await?;
    let row = sqlx::query_as::<_, CredentialRow>(
        "UPDATE user_password_credentials SET status='revoked',revoked_at=NOW()
         WHERE realm_id=$1 AND principal_id=$2 AND id=$3
           AND status='active' AND revoked_at IS NULL
         RETURNING id,principal_id,status,created_at,last_used_at,revoked_at",
    )
    .bind(&realm_id)
    .bind(&user_id)
    .bind(&credential_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| KernelError::conflict("password credential is not active"))?;
    let revision = advance_revision(&mut transaction, &realm_id, &user_id).await?;
    advance_security_revision(&mut transaction, &realm_id, &user_id).await?;
    append_audit(
        &mut transaction,
        &context,
        &realm_id,
        &user_id,
        "user.password.revoked",
        AuditMetadata {
            related_id: Some(credential_id),
            revision: Some(revision),
            ..Default::default()
        },
    )
    .await?;
    transaction.commit().await.map_err(identity_write_error)?;
    Ok(Json(row.into_model()?))
}

async fn advance_revision(
    transaction: &mut Transaction<'_, Postgres>,
    realm_id: &str,
    user_id: &str,
) -> Result<i64, KernelError> {
    sqlx::query_scalar(
        "UPDATE principals SET revision=revision+1,updated_at=NOW()
         WHERE realm_id=$1 AND id=$2 RETURNING revision",
    )
    .bind(realm_id)
    .bind(user_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(identity_write_error)
}

async fn advance_security_revision(
    transaction: &mut Transaction<'_, Postgres>,
    realm_id: &str,
    user_id: &str,
) -> Result<(), KernelError> {
    sqlx::query(
        "UPDATE principals SET security_revision=security_revision+1
         WHERE realm_id=$1 AND id=$2",
    )
    .bind(realm_id)
    .bind(user_id)
    .execute(&mut **transaction)
    .await
    .map_err(identity_write_error)?;
    Ok(())
}

async fn append_audit(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    realm_id: &str,
    user_id: &str,
    event_type: &str,
    metadata: AuditMetadata,
) -> Result<(), KernelError> {
    audit::append_with_actor(
        transaction,
        AuditEvent {
            realm_id,
            event_type,
            object_type: "user",
            object_id: user_id,
            metadata,
        },
        context.audit_actor(),
    )
    .await?;
    tracing::info!(
        realm_id,
        user_id,
        operation = event_type,
        correlation_id = context.correlation_id.as_deref().unwrap_or(""),
        "User management mutation recorded"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode},
        response::Response,
    };
    use chrono::Utc;
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};
    use shared::{
        Page, PasswordCredentialStatus, PasswordCredentialSummary, UserDetail, UserSummary,
    };
    use sqlx::PgPool;
    use tower::ServiceExt;

    use crate::{AppState, app, config::SecurityConfig};

    use super::{decode_cursor, encode_cursor};

    const ADMIN_TOKEN: &str = "01234567890123456789012345678901";

    fn test_app(pool: PgPool) -> Router {
        app(AppState::from_config(
            pool,
            SecurityConfig::for_tests(ADMIN_TOKEN),
        ))
    }

    async fn send(app: &Router, method: Method, uri: &str, body: Option<Value>) -> Response {
        send_with_token(app, method, uri, body, ADMIN_TOKEN).await
    }

    async fn send_with_token(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        token: &str,
    ) -> Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("x-request-id", "req_identity_test");
        let body = match body {
            Some(value) => {
                builder = builder.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&value).unwrap())
            }
            None => Body::empty(),
        };
        app.clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn decode<T: DeserializeOwned>(response: Response) -> T {
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn insert_realm(pool: &PgPool, id: &str, slug: &str) {
        sqlx::query(
            "INSERT INTO realms(id,slug,name,issuer,security_config)
             VALUES($1,$2,$3,$4,'{}'::jsonb)",
        )
        .bind(id)
        .bind(slug)
        .bind(format!("Realm {slug}"))
        .bind(format!("https://auth.example/{slug}"))
        .execute(pool)
        .await
        .unwrap();
    }

    async fn create_raw_user(
        pool: &PgPool,
        realm_id: &str,
        user_id: &str,
        identifier_id: &str,
        email: &str,
    ) -> Result<(), sqlx::Error> {
        let mut transaction = pool.begin().await?;
        sqlx::query("INSERT INTO principals(id,realm_id,kind) VALUES($1,$2,'user')")
            .bind(user_id)
            .bind(realm_id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query(
            "INSERT INTO users(principal_id,realm_id,principal_kind,display_name)
             VALUES($1,$2,'user','Test User')",
        )
        .bind(user_id)
        .bind(realm_id)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(
            "INSERT INTO user_identifiers
             (id,realm_id,principal_id,kind,value,normalized_value,is_primary)
             VALUES($1,$2,$3,'email',$4,lower($4),TRUE)",
        )
        .bind(identifier_id)
        .bind(realm_id)
        .bind(user_id)
        .bind(email)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await
    }

    async fn prepare_control_client(pool: &PgPool) {
        insert_realm(pool, "rlm_control", "control").await;
        sqlx::query(
            "INSERT INTO oauth_clients
             (id,realm_id,name,client_type,status,token_endpoint_auth_method,grant_types)
             VALUES('cli_console','rlm_control','Console','confidential','active',
                    'client_secret_basic',ARRAY['authorization_code','refresh_token'])",
        )
        .execute(pool)
        .await
        .unwrap();
    }

    async fn issue_role_token(
        pool: &PgPool,
        state: &AppState,
        label: &str,
        role_id: &str,
        realm_id: &str,
    ) -> String {
        let operator_id = format!("opr_{label}");
        let session_id = format!("ses_{label}");
        let token = format!("atk.{label}.01234567890123456789012345678901");
        let session_secret = format!("ses.{label}.01234567890123456789012345678901");
        let revision: i64 =
            sqlx::query_scalar("SELECT revision FROM authorization_state WHERE singleton=TRUE")
                .fetch_one(pool)
                .await
                .unwrap();
        sqlx::query("INSERT INTO operator_principals(id,login_name,display_name) VALUES($1,$2,$3)")
            .bind(&operator_id)
            .bind(format!("{label}.operator"))
            .bind(format!("{label} operator"))
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO operator_role_assignments(id,operator_id,role_id,realm_id)
             VALUES($1,$2,$3,$4)",
        )
        .bind(format!("ora_{label}"))
        .bind(&operator_id)
        .bind(role_id)
        .bind(realm_id)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO operator_sessions
             (id,operator_id,client_id,realm_id,session_verifier,authorization_revision,expires_at)
             VALUES($1,$2,'cli_console','rlm_control',$3,$4,NOW()+INTERVAL '1 hour')",
        )
        .bind(&session_id)
        .bind(&operator_id)
        .bind(crate::operator::verifier(state, session_secret.as_bytes()).unwrap())
        .bind(revision)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO operator_access_tokens
             (id,token_verifier,session_id,operator_id,client_id,audience,
              authorization_revision,session_revision,scopes,expires_at)
             VALUES($1,$2,$3,$4,'cli_console','auth360-management',$5,1,
                    ARRAY['auth360.management'],NOW()+INTERVAL '10 minutes')",
        )
        .bind(format!("atk_{label}"))
        .bind(crate::operator::verifier(state, token.as_bytes()).unwrap())
        .bind(session_id)
        .bind(operator_id)
        .bind(revision)
        .execute(pool)
        .await
        .unwrap();
        token
    }

    #[test]
    fn user_cursor_is_opaque_and_rejects_malformed_values() {
        let now = Utc::now();
        let encoded = encode_cursor(now, "usr_0123456789abcdef0123456789abcdef".into()).unwrap();
        let (decoded, id) = decode_cursor(Some(&encoded)).unwrap();
        assert_eq!(decoded.unwrap().timestamp(), now.timestamp());
        assert_eq!(id.as_deref(), Some("usr_0123456789abcdef0123456789abcdef"));
        assert!(decode_cursor(Some("not-a-cursor")).is_err());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn migration_enforces_subtype_primary_realm_and_immutability(pool: PgPool) {
        insert_realm(&pool, "rlm_identity_a", "identity-a").await;
        insert_realm(&pool, "rlm_identity_b", "identity-b").await;

        let mut incomplete = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO principals(id,realm_id,kind)
             VALUES('usr_00000000000000000000000000000001','rlm_identity_a','user')",
        )
        .execute(&mut *incomplete)
        .await
        .unwrap();
        assert!(incomplete.commit().await.is_err());

        create_raw_user(
            &pool,
            "rlm_identity_a",
            "usr_00000000000000000000000000000002",
            "uid_00000000000000000000000000000002",
            "Person@Example.test",
        )
        .await
        .unwrap();

        assert!(
            sqlx::query(
                "UPDATE principals SET realm_id='rlm_identity_b'
                 WHERE id='usr_00000000000000000000000000000002'",
            )
            .execute(&pool)
            .await
            .is_err()
        );
        assert!(
            sqlx::query(
                "UPDATE principals SET revision=0
                 WHERE id='usr_00000000000000000000000000000002'",
            )
            .execute(&pool)
            .await
            .is_err()
        );
        assert!(
            sqlx::query(
                "UPDATE principals SET status='disabled',disabled_at=NULL
                 WHERE id='usr_00000000000000000000000000000002'",
            )
            .execute(&pool)
            .await
            .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM realms WHERE id='rlm_identity_a'")
                .execute(&pool)
                .await
                .is_err()
        );

        let mut without_primary = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO principals(id,realm_id,kind)
             VALUES('usr_00000000000000000000000000000003','rlm_identity_a','user')",
        )
        .execute(&mut *without_primary)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO users(principal_id,realm_id,principal_kind,display_name)
             VALUES('usr_00000000000000000000000000000003','rlm_identity_a','user','No Primary')",
        )
        .execute(&mut *without_primary)
        .await
        .unwrap();
        assert!(without_primary.commit().await.is_err());

        sqlx::query(
            "INSERT INTO user_identifiers
             (id,realm_id,principal_id,kind,value,normalized_value,is_primary)
             VALUES('uid_00000000000000000000000000000004','rlm_identity_a',
             'usr_00000000000000000000000000000002','email','other@example.test',
             'other@example.test',FALSE)",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            sqlx::query(
                "UPDATE user_identifiers SET is_primary=TRUE
                 WHERE id='uid_00000000000000000000000000000004'",
            )
            .execute(&pool)
            .await
            .is_err()
        );

        let realm_admin_permissions: Vec<String> = sqlx::query_scalar(
            "SELECT permission_code FROM operator_role_permissions
             WHERE role_id='rol_realm_administrator' AND permission_code LIKE 'user_%'
             ORDER BY permission_code",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            realm_admin_permissions,
            vec![
                "user_credentials_manage",
                "user_manage",
                "user_read",
                "user_session_read",
                "user_session_revoke",
                "user_session_revoke_all",
            ]
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn uniqueness_is_realm_scoped_and_safe_under_race(pool: PgPool) {
        insert_realm(&pool, "rlm_race_a", "race-a").await;
        insert_realm(&pool, "rlm_race_b", "race-b").await;

        let first = create_raw_user(
            &pool,
            "rlm_race_a",
            "usr_10000000000000000000000000000001",
            "uid_10000000000000000000000000000001",
            "race@example.test",
        );
        let second = create_raw_user(
            &pool,
            "rlm_race_a",
            "usr_10000000000000000000000000000002",
            "uid_10000000000000000000000000000002",
            "RACE@example.test",
        );
        let (first, second) = tokio::join!(first, second);
        assert_ne!(first.is_ok(), second.is_ok());

        create_raw_user(
            &pool,
            "rlm_race_b",
            "usr_10000000000000000000000000000003",
            "uid_10000000000000000000000000000003",
            "race@example.test",
        )
        .await
        .unwrap();

        let winner: String = sqlx::query_scalar(
            "SELECT principal_id FROM user_identifiers
             WHERE realm_id='rlm_race_a' AND normalized_value='race@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO user_password_credentials
             (id,realm_id,principal_id,password_hash)
             VALUES('upc_10000000000000000000000000000001','rlm_race_a',$1,'$argon2id$one')",
        )
        .bind(&winner)
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            sqlx::query(
                "INSERT INTO user_password_credentials
                 (id,realm_id,principal_id,password_hash)
                 VALUES('upc_10000000000000000000000000000002','rlm_race_a',$1,'$argon2id$two')",
            )
            .bind(&winner)
            .execute(&pool)
            .await
            .is_err()
        );

        let app = test_app(pool.clone());
        let reset_uri = format!("/v1/realms/rlm_race_a/users/{winner}/password");
        let first_reset = send(
            &app,
            Method::POST,
            &reset_uri,
            Some(json!({
                "expected_revision": 1,
                "password": "first-concurrent-password"
            })),
        );
        let second_reset = send(
            &app,
            Method::POST,
            &reset_uri,
            Some(json!({
                "expected_revision": 1,
                "password": "second-concurrent-password"
            })),
        );
        let (first_reset, second_reset) = tokio::join!(first_reset, second_reset);
        assert_ne!(
            first_reset.status() == StatusCode::OK,
            second_reset.status() == StatusCode::OK
        );
        assert!([first_reset.status(), second_reset.status()].contains(&StatusCode::CONFLICT));
        let active_passwords: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_password_credentials
             WHERE realm_id='rlm_race_a' AND principal_id=$1
               AND status='active' AND revoked_at IS NULL",
        )
        .bind(&winner)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(active_passwords, 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn management_api_covers_user_identifier_credential_and_lifecycle(pool: PgPool) {
        insert_realm(&pool, "rlm_api_users", "api-users").await;
        insert_realm(&pool, "rlm_api_other", "api-other").await;
        let app = test_app(pool.clone());

        let create = send(
            &app,
            Method::POST,
            "/v1/realms/rlm_api_users/users",
            Some(json!({
                "display_name": "Ada Lovelace",
                "email": " Ada+math@Example.test ",
                "initial_password": "sentinel-initial-password"
            })),
        )
        .await;
        assert_eq!(create.status(), StatusCode::CREATED);
        let bytes = to_bytes(create.into_body(), usize::MAX).await.unwrap();
        let public_body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!public_body.contains("sentinel-initial-password"));
        assert!(!public_body.contains("argon2"));
        let mut user: UserDetail = serde_json::from_str(&public_body).unwrap();
        assert!(user.id.starts_with("usr_"));
        assert_eq!(user.identifiers[0].value, "Ada+math@Example.test");
        assert_eq!(user.revision, 1);
        let original_identifier_id = user.identifiers[0].id.clone();

        let duplicate = send(
            &app,
            Method::POST,
            "/v1/realms/rlm_api_users/users",
            Some(json!({
                "display_name": "Duplicate",
                "email": "ada+math@example.test"
            })),
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);
        let duplicate_orphans: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE realm_id='rlm_api_users' AND display_name='Duplicate'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(duplicate_orphans, 0);

        let invalid_initial_password = send(
            &app,
            Method::POST,
            "/v1/realms/rlm_api_users/users",
            Some(json!({
                "display_name": "Invalid Password",
                "email": "invalid-password@example.test",
                "initial_password": "short"
            })),
        )
        .await;
        assert_eq!(invalid_initial_password.status(), StatusCode::BAD_REQUEST);
        let failed_create_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE realm_id='rlm_api_users' AND display_name='Invalid Password'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(failed_create_rows, 0);

        let second_user: UserDetail = decode(
            send(
                &app,
                Method::POST,
                "/v1/realms/rlm_api_users/users",
                Some(json!({
                    "display_name": "Grace Hopper",
                    "email": "grace@example.test"
                })),
            )
            .await,
        )
        .await;
        let first_page: Page<UserSummary> = decode(
            send(
                &app,
                Method::GET,
                "/v1/realms/rlm_api_users/users?limit=1",
                None,
            )
            .await,
        )
        .await;
        assert_eq!(first_page.items.len(), 1);
        let first_page_id = first_page.items[0].id.clone();
        let cursor = first_page
            .next_cursor
            .expect("second User requires a cursor");
        let second_page: Page<UserSummary> = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_api_users/users?limit=1&cursor={cursor}"),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(second_page.items.len(), 1);
        assert_ne!(first_page_id, second_page.items[0].id);
        assert!([first_page_id, second_page.items[0].id.clone()].contains(&user.id));
        assert!(
            [
                first_page.items[0].id.clone(),
                second_page.items[0].id.clone()
            ]
            .contains(&second_user.id)
        );

        for invalid_uri in [
            "/v1/realms/rlm_api_users/users?limit=0",
            "/v1/realms/rlm_api_users/users?cursor=not-a-cursor",
            "/v1/realms/rlm_api_users/users?future_filter=value",
        ] {
            assert_eq!(
                send(&app, Method::GET, invalid_uri, None).await.status(),
                StatusCode::BAD_REQUEST
            );
        }

        let list: Page<UserSummary> = decode(
            send(
                &app,
                Method::GET,
                "/v1/realms/rlm_api_users/users?email=ADA%2Bmath%40EXAMPLE.test&limit=10",
                None,
            )
            .await,
        )
        .await;
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].id, user.id);

        let foreign = send(
            &app,
            Method::GET,
            &format!("/v1/realms/rlm_api_other/users/{}", user.id),
            None,
        )
        .await;
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
        let initial_credentials: Vec<PasswordCredentialSummary> = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_api_users/users/{}/credentials", user.id),
                None,
            )
            .await,
        )
        .await;
        let initial_credential_id = initial_credentials[0].id.clone();
        assert_eq!(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_api_other/users/{}/credentials", user.id),
                None,
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        for (method, uri, body) in [
            (
                Method::POST,
                format!("/v1/realms/rlm_api_other/users/{}/disable", user.id),
                json!({"expected_revision": 1}),
            ),
            (
                Method::POST,
                format!("/v1/realms/rlm_api_other/users/{}/enable", user.id),
                json!({"expected_revision": 1}),
            ),
            (
                Method::POST,
                format!("/v1/realms/rlm_api_other/users/{}/identifiers", user.id),
                json!({
                    "expected_revision": 1,
                    "kind": "email",
                    "value": "foreign-add@example.test"
                }),
            ),
            (
                Method::DELETE,
                format!(
                    "/v1/realms/rlm_api_other/users/{}/identifiers/{}",
                    user.id, original_identifier_id
                ),
                json!({"expected_revision": 1}),
            ),
            (
                Method::POST,
                format!("/v1/realms/rlm_api_other/users/{}/password", user.id),
                json!({
                    "expected_revision": 1,
                    "password": "foreign-password-value"
                }),
            ),
            (
                Method::DELETE,
                format!(
                    "/v1/realms/rlm_api_other/users/{}/credentials/{}",
                    user.id, initial_credential_id
                ),
                json!({"expected_revision": 1}),
            ),
        ] {
            assert_eq!(
                send(&app, method, &uri, Some(body)).await.status(),
                StatusCode::NOT_FOUND,
                "foreign route leaked through {uri}"
            );
        }
        let foreign_audit: Page<shared::AuditEventRecord> = decode(
            send(
                &app,
                Method::GET,
                &format!(
                    "/v1/realms/rlm_api_other/audit-events?object_type=user&object_id={}",
                    user.id
                ),
                None,
            )
            .await,
        )
        .await;
        assert!(foreign_audit.items.is_empty());
        assert_eq!(
            send(
                &app,
                Method::PATCH,
                &format!("/v1/realms/rlm_api_other/users/{}", user.id),
                Some(json!({"expected_revision": 1, "display_name": "Foreign write"})),
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(
                &app,
                Method::PATCH,
                &format!(
                    "/v1/realms/rlm_api_other/users/{}/identifiers/{}",
                    user.id, original_identifier_id
                ),
                Some(json!({"expected_revision": 1, "value": "foreign@example.test"})),
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );

        user = decode(
            send(
                &app,
                Method::PATCH,
                &format!("/v1/realms/rlm_api_users/users/{}", user.id),
                Some(json!({"expected_revision": 1, "display_name": "Ada Byron"})),
            )
            .await,
        )
        .await;
        assert_eq!(user.display_name, "Ada Byron");
        assert_eq!(user.revision, 2);
        let stale_profile = send(
            &app,
            Method::PATCH,
            &format!("/v1/realms/rlm_api_users/users/{}", user.id),
            Some(json!({"expected_revision": 1, "display_name": "Stale writer"})),
        )
        .await;
        assert_eq!(stale_profile.status(), StatusCode::CONFLICT);

        user = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/rlm_api_users/users/{}/identifiers", user.id),
                Some(json!({
                    "expected_revision": 2,
                    "kind": "email",
                    "value": "ada.secondary@example.test",
                    "make_primary": false
                })),
            )
            .await,
        )
        .await;
        let secondary_identifier_id = user
            .identifiers
            .iter()
            .find(|item| item.value == "ada.secondary@example.test")
            .unwrap()
            .id
            .clone();
        assert_eq!(user.revision, 3);
        user = decode(
            send(
                &app,
                Method::PATCH,
                &format!(
                    "/v1/realms/rlm_api_users/users/{}/identifiers/{}",
                    user.id, secondary_identifier_id
                ),
                Some(json!({
                    "expected_revision": 3,
                    "value": "ada.secondary.updated@example.test"
                })),
            )
            .await,
        )
        .await;
        assert_eq!(user.revision, 4);
        user = decode(
            send(
                &app,
                Method::PATCH,
                &format!(
                    "/v1/realms/rlm_api_users/users/{}/identifiers/{}",
                    user.id, secondary_identifier_id
                ),
                Some(json!({"expected_revision": 4, "make_primary": true})),
            )
            .await,
        )
        .await;
        assert_eq!(user.revision, 5);
        assert!(
            user.identifiers
                .iter()
                .any(|item| item.id == secondary_identifier_id && item.is_primary)
        );
        user = decode(
            send(
                &app,
                Method::DELETE,
                &format!(
                    "/v1/realms/rlm_api_users/users/{}/identifiers/{}",
                    user.id, original_identifier_id
                ),
                Some(json!({"expected_revision": 5})),
            )
            .await,
        )
        .await;
        assert_eq!(user.revision, 6);

        let invalid_password = send(
            &app,
            Method::POST,
            &format!("/v1/realms/rlm_api_users/users/{}/password", user.id),
            Some(json!({
                "expected_revision": 6,
                "password": "sentinel"
            })),
        )
        .await;
        assert_eq!(invalid_password.status(), StatusCode::BAD_REQUEST);
        let invalid_password_body = to_bytes(invalid_password.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(!String::from_utf8_lossy(&invalid_password_body).contains("sentinel"));

        let credential: PasswordCredentialSummary = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/rlm_api_users/users/{}/password", user.id),
                Some(json!({
                    "expected_revision": 6,
                    "password": "sentinel-replacement-password"
                })),
            )
            .await,
        )
        .await;
        assert_eq!(credential.status, PasswordCredentialStatus::Active);
        assert!(credential.id.starts_with("upc_"));

        let second: PasswordCredentialSummary = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/rlm_api_users/users/{}/password", user.id),
                Some(json!({
                    "expected_revision": 7,
                    "password": "sentinel-second-replacement"
                })),
            )
            .await,
        )
        .await;
        let credentials: Vec<PasswordCredentialSummary> = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_api_users/users/{}/credentials", user.id),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(credentials.len(), 3);
        assert_eq!(
            credentials
                .iter()
                .filter(|item| item.status == PasswordCredentialStatus::Active)
                .count(),
            1
        );

        let revoked: PasswordCredentialSummary = decode(
            send(
                &app,
                Method::DELETE,
                &format!(
                    "/v1/realms/rlm_api_users/users/{}/credentials/{}",
                    user.id, second.id
                ),
                Some(json!({"expected_revision": 8})),
            )
            .await,
        )
        .await;
        assert_eq!(revoked.status, PasswordCredentialStatus::Revoked);

        user = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/rlm_api_users/users/{}/disable", user.id),
                Some(json!({"expected_revision": 9})),
            )
            .await,
        )
        .await;
        assert_eq!(user.status, shared::PrincipalStatus::Disabled);
        assert_eq!(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/rlm_api_users/users/{}/disable", user.id),
                Some(json!({"expected_revision": 10})),
            )
            .await
            .status(),
            StatusCode::CONFLICT
        );
        user = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/rlm_api_users/users/{}/enable", user.id),
                Some(json!({"expected_revision": 10})),
            )
            .await,
        )
        .await;
        assert_eq!(user.status, shared::PrincipalStatus::Active);

        let audit_text: String = sqlx::query_scalar(
            "SELECT COALESCE(string_agg(event_type || metadata::text, ' '), '')
             FROM audit_events WHERE realm_id='rlm_api_users' AND object_id=$1",
        )
        .bind(&user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(audit_text.contains("user.created"));
        assert!(audit_text.contains("user.updated"));
        assert!(audit_text.contains("user.identifier.added"));
        assert!(audit_text.contains("user.identifier.updated"));
        assert!(audit_text.contains("user.password.replaced"));
        assert!(audit_text.contains("user.password.revoked"));
        assert!(audit_text.contains("user.identifier.primary_changed"));
        assert!(audit_text.contains("user.identifier.removed"));
        assert!(audit_text.contains("user.disabled"));
        assert!(audit_text.contains("user.enabled"));
        assert!(!audit_text.contains("Ada+math"));
        assert!(!audit_text.contains("sentinel"));
        let stored_hash: String = sqlx::query_scalar(
            "SELECT password_hash FROM user_password_credentials
             WHERE realm_id='rlm_api_users' AND principal_id=$1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(stored_hash.starts_with("$argon2id$"));
        assert!(!stored_hash.contains("sentinel"));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn management_api_enforces_builtin_user_permission_matrix(pool: PgPool) {
        insert_realm(&pool, "rlm_permissions", "permissions").await;
        prepare_control_client(&pool).await;
        let state = AppState::from_config(pool.clone(), SecurityConfig::for_tests(ADMIN_TOKEN));
        let app = app(state.clone());
        let user: UserDetail = decode(
            send(
                &app,
                Method::POST,
                "/v1/realms/rlm_permissions/users",
                Some(json!({
                    "display_name": "Permission Subject",
                    "email": "permissions@example.test"
                })),
            )
            .await,
        )
        .await;

        let realm_admin = issue_role_token(
            &pool,
            &state,
            "identityrealmadmin",
            "rol_realm_administrator",
            "rlm_permissions",
        )
        .await;
        assert_eq!(
            send_with_token(
                &app,
                Method::POST,
                "/v1/realms/rlm_permissions/users",
                Some(json!({
                    "display_name": "Realm Admin Created",
                    "email": "realm-admin@example.test"
                })),
                &realm_admin,
            )
            .await
            .status(),
            StatusCode::CREATED
        );

        let auditor = issue_role_token(
            &pool,
            &state,
            "identityauditor",
            "rol_auditor",
            "rlm_permissions",
        )
        .await;
        assert_eq!(
            send_with_token(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_permissions/users/{}", user.id),
                None,
                &auditor,
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_with_token(
                &app,
                Method::PATCH,
                &format!("/v1/realms/rlm_permissions/users/{}", user.id),
                Some(json!({"expected_revision": 1, "display_name": "Denied"})),
                &auditor,
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send_with_token(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_permissions/users/{}/credentials", user.id),
                None,
                &auditor,
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        let security = issue_role_token(
            &pool,
            &state,
            "identitysecurity",
            "rol_security_administrator",
            "rlm_permissions",
        )
        .await;
        assert_eq!(
            send_with_token(
                &app,
                Method::PATCH,
                &format!("/v1/realms/rlm_permissions/users/{}", user.id),
                Some(json!({"expected_revision": 1, "display_name": "Denied"})),
                &security,
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send_with_token(
                &app,
                Method::POST,
                &format!("/v1/realms/rlm_permissions/users/{}/password", user.id),
                Some(json!({
                    "expected_revision": 1,
                    "password": "security-admin-password"
                })),
                &security,
            )
            .await
            .status(),
            StatusCode::OK
        );
        let (actor_operator_id, correlation_id): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT actor_operator_id,correlation_id FROM audit_events
                 WHERE realm_id='rlm_permissions' AND object_id=$1
                   AND event_type='user.password.set' ORDER BY occurred_at DESC LIMIT 1",
        )
        .bind(&user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(actor_operator_id.as_deref(), Some("opr_identitysecurity"));
        assert_eq!(correlation_id.as_deref(), Some("req_identity_test"));
        assert_eq!(
            send_with_token(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_permissions/users/{}/credentials", user.id),
                None,
                &security,
            )
            .await
            .status(),
            StatusCode::OK
        );

        let developer = issue_role_token(
            &pool,
            &state,
            "identitydeveloper",
            "rol_developer",
            "rlm_permissions",
        )
        .await;
        assert_eq!(
            send_with_token(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_permissions/users/{}", user.id),
                None,
                &developer,
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        let agent_operator = issue_role_token(
            &pool,
            &state,
            "identityagent",
            "rol_agent_operator",
            "rlm_permissions",
        )
        .await;
        assert_eq!(
            send_with_token(
                &app,
                Method::GET,
                &format!("/v1/realms/rlm_permissions/users/{}", user.id),
                None,
                &agent_operator,
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
    }
}
