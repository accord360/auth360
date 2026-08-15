use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{Request, StatusCode, header},
    middleware::Next,
    response::Response,
    routing::{delete, get, post, put},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use shared::{
    AddRedirectUriRequest, ClientAllowedScope, ClientAuthMethod, ClientCredentialMetadata,
    CreateClientSecretRequest, CreateOAuthClientRequest, CreateRealmRequest,
    CreateResourceServerRequest, CreateScopeRequest, CreateSigningKeyRequest, CreatedClientSecret,
    LifecycleStatus, OAuthClient, OAuthClientType, Realm, RedirectUri, ResourceServer, Scope,
    SigningAlgorithm, SigningKeyMetadata, SigningKeyStatus, TokenProfile, UpdateOAuthClientRequest,
    UpdateRealmRequest, UpdateResourceServerRequest,
};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    AppState,
    audit::{self, AuditEvent, AuditMetadata},
    domain::{
        new_id, parse_optional_future_time, validate_audience, validate_client, validate_issuer,
        validate_name, validate_redirect_uri, validate_scope_name, validate_security_config,
        validate_slug,
    },
    error::KernelError,
    operator::{
        ManagementContext, require_client_permission_in_transaction,
        require_permission_in_transaction, require_workspace_permission_in_transaction,
    },
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/realms", post(create_realm))
        .route("/realms/{realm_id}", get(get_realm).patch(update_realm))
        .route("/realms/{realm_id}/clients", post(create_client))
        .route(
            "/realms/{realm_id}/clients/{client_id}",
            get(get_client).patch(update_client),
        )
        .route(
            "/realms/{realm_id}/clients/{client_id}/redirect-uris",
            get(list_redirect_uris).post(add_redirect_uri),
        )
        .route(
            "/realms/{realm_id}/clients/{client_id}/redirect-uris/{redirect_id}",
            delete(remove_redirect_uri),
        )
        .route(
            "/realms/{realm_id}/clients/{client_id}/credentials",
            get(list_client_credentials).post(create_client_secret),
        )
        .route(
            "/realms/{realm_id}/clients/{client_id}/credentials/{credential_id}",
            delete(revoke_client_credential),
        )
        .route(
            "/realms/{realm_id}/resource-servers",
            post(create_resource_server),
        )
        .route(
            "/realms/{realm_id}/resource-servers/{resource_id}",
            get(get_resource_server).patch(update_resource_server),
        )
        .route(
            "/realms/{realm_id}/resource-servers/{resource_id}/scopes",
            get(list_scopes).post(create_scope),
        )
        .route(
            "/realms/{realm_id}/clients/{client_id}/allowed-scopes/{scope_id}",
            put(allow_client_scope).delete(remove_client_scope),
        )
        .route("/realms/{realm_id}/signing-keys", post(create_signing_key))
        .route(
            "/realms/{realm_id}/signing-keys/{key_id}/activate",
            post(activate_signing_key),
        )
        .route(
            "/realms/{realm_id}/signing-keys/{key_id}/retire",
            post(retire_signing_key),
        )
}

pub async fn require_admin(
    State(state): State<AppState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, KernelError> {
    let Some(expected) = state.security().bootstrap_admin.as_ref() else {
        return Err(KernelError::unauthorized());
    };
    let Some(value) = request.headers().get(header::AUTHORIZATION) else {
        return Err(KernelError::unauthorized());
    };
    let Ok(value) = value.to_str() else {
        return Err(KernelError::unauthorized());
    };
    let Some(candidate) = value.strip_prefix("Bearer ") else {
        return Err(KernelError::unauthorized());
    };
    if !expected.matches(candidate.as_bytes()) {
        return Err(KernelError::unauthorized());
    }
    let correlation_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .map(str::to_owned);
    request.extensions_mut().insert(ManagementContext {
        operator_id: None,
        session_id: None,
        client_id: None,
        account_id: None,
        workspace_id: None,
        workspace_user_id: None,
        authorization_revision: 0,
        session_revision: 0,
        legacy_bootstrap: true,
        correlation_id,
    });
    Ok(next.run(request).await)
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

async fn create_realm(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Json(input): Json<CreateRealmRequest>,
) -> Result<(StatusCode, Json<Realm>), KernelError> {
    validate_slug(&input.slug)?;
    let name = validate_name(&input.name)?;
    let issuer = validate_issuer(&input.issuer, state.security().environment)?;
    validate_security_config(&input.security)?;
    let id = new_id("rlm");
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        "realm_manage",
        &input.workspace_id,
    )
    .await?;
    let creator = context.operator_id.as_deref();
    let row = sqlx::query_as::<_, RealmRow>(
        "INSERT INTO realms (id, workspace_id, created_by_operator_id, created_by_account_id,
                             created_by_workspace_user_id, slug, name, issuer, security_config)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, workspace_id, created_by_operator_id, slug, name, issuer, status, security_config, config_revision,
                   created_at, updated_at",
    )
    .bind(&id)
    .bind(&input.workspace_id)
    .bind(creator)
    .bind(context.account_id.as_deref())
    .bind(context.workspace_user_id.as_deref())
    .bind(&input.slug)
    .bind(&name)
    .bind(issuer.as_str().trim_end_matches('/'))
    .bind(serde_json::to_value(&input.security).map_err(|_| KernelError::Internal)?)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "realm slug or issuer already exists"))?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &id,
            event_type: "realm.created",
            object_type: "realm",
            object_id: &id,
            metadata: AuditMetadata {
                name: Some(name),
                status: Some("active".into()),
                ..AuditMetadata::default()
            },
        },
        context.audit_actor(),
    )
    .await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(row.into_model()?)))
}

async fn get_realm(
    State(state): State<AppState>,
    Path(realm_id): Path<String>,
) -> Result<Json<Realm>, KernelError> {
    Ok(Json(
        fetch_realm(state.db(), &realm_id).await?.into_model()?,
    ))
}

async fn update_realm(
    State(state): State<AppState>,
    Path(realm_id): Path<String>,
    Extension(context): Extension<ManagementContext>,
    Json(input): Json<UpdateRealmRequest>,
) -> Result<Json<Realm>, KernelError> {
    let name = validate_name(&input.name)?;
    validate_security_config(&input.security)?;
    let status = lifecycle_value(input.status);
    let security = serde_json::to_value(&input.security).map_err(|_| KernelError::Internal)?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "realm_manage", Some(&realm_id))
        .await?;
    let row = sqlx::query_as::<_, RealmRow>(
        "UPDATE realms
         SET name = $3, status = $4, security_config = $5,
             config_revision = config_revision + 1, updated_at = NOW()
         WHERE id = $1 AND config_revision = $2
         RETURNING id, workspace_id, created_by_operator_id, slug, name, issuer, status, security_config, config_revision,
                   created_at, updated_at",
    )
    .bind(&realm_id)
    .bind(input.expected_revision)
    .bind(&name)
    .bind(status)
    .bind(security)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(row) = row else {
        let current_revision: Option<i64> =
            sqlx::query_scalar("SELECT config_revision FROM realms WHERE id = $1")
                .bind(&realm_id)
                .fetch_optional(&mut *transaction)
                .await?;
        return Err(if let Some(current_revision) = current_revision {
            KernelError::revision_conflict("realm revision is stale", current_revision)
        } else {
            KernelError::not_found("realm")
        });
    };
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &realm_id,
            event_type: "realm.updated",
            object_type: "realm",
            object_id: &realm_id,
            metadata: AuditMetadata {
                name: Some(name),
                status: Some(status.into()),
                ..AuditMetadata::default()
            },
        },
        context.audit_actor(),
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(row.into_model()?))
}

async fn fetch_realm(pool: &sqlx::PgPool, realm_id: &str) -> Result<RealmRow, KernelError> {
    sqlx::query_as::<_, RealmRow>(
        "SELECT id, workspace_id, created_by_operator_id, slug, name, issuer, status, security_config, config_revision,
                created_at, updated_at
         FROM realms WHERE id = $1",
    )
    .bind(realm_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| KernelError::not_found("realm"))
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
            client_type: client_type(&self.client_type)?,
            status: lifecycle(&self.status)?,
            token_endpoint_auth_method: auth_method(&self.token_endpoint_auth_method)?,
            grant_types: self.grant_types,
            require_pkce: self.require_pkce,
            require_dpop: self.require_dpop,
            created_at: timestamp(self.created_at),
            updated_at: timestamp(self.updated_at),
        })
    }
}

async fn create_client(
    State(state): State<AppState>,
    Path(realm_id): Path<String>,
    Extension(context): Extension<ManagementContext>,
    Json(input): Json<CreateOAuthClientRequest>,
) -> Result<(StatusCode, Json<OAuthClient>), KernelError> {
    let name = validate_client(&input)?;
    let id = new_id("cli");
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "client_manage", Some(&realm_id))
        .await?;
    ensure_realm(&mut transaction, &realm_id).await?;
    let row = sqlx::query_as::<_, ClientRow>(
        "INSERT INTO oauth_clients
         (id, realm_id, workspace_id, created_by_operator_id, created_by_account_id,
          created_by_workspace_user_id, name, client_type, token_endpoint_auth_method, grant_types, require_dpop)
         SELECT $1, r.id, r.workspace_id, $3, $4, $5, $6, $7, $8, $9, $10 FROM realms r WHERE r.id=$2
         RETURNING id, realm_id, workspace_id, created_by_operator_id, name, client_type, status, token_endpoint_auth_method,
                   grant_types, require_pkce, require_dpop, created_at, updated_at",
    )
    .bind(&id)
    .bind(&realm_id)
    .bind(context.operator_id.as_deref())
    .bind(context.account_id.as_deref())
    .bind(context.workspace_user_id.as_deref())
    .bind(&name)
    .bind(client_type_value(input.client_type))
    .bind(auth_method_value(input.token_endpoint_auth_method))
    .bind(&input.grant_types)
    .bind(input.require_dpop)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "client already exists"))?;
    append_named_audit(
        &mut transaction,
        &context,
        &realm_id,
        "client.created",
        "client",
        &id,
        &name,
    )
    .await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(row.into_model()?)))
}

async fn get_client(
    State(state): State<AppState>,
    Path((realm_id, client_id)): Path<(String, String)>,
) -> Result<Json<OAuthClient>, KernelError> {
    let row = fetch_client(state.db(), &realm_id, &client_id).await?;
    Ok(Json(row.into_model()?))
}

async fn update_client(
    State(state): State<AppState>,
    Path((realm_id, client_id)): Path<(String, String)>,
    Extension(context): Extension<ManagementContext>,
    Json(input): Json<UpdateOAuthClientRequest>,
) -> Result<Json<OAuthClient>, KernelError> {
    let name = validate_name(&input.name)?;
    let status = lifecycle_value(input.status);
    let mut transaction = state.db().begin().await?;
    require_client_permission_in_transaction(
        &mut transaction,
        &context,
        "client_manage",
        &realm_id,
        &client_id,
    )
    .await?;
    let row = sqlx::query_as::<_, ClientRow>(
        "UPDATE oauth_clients
         SET name = $3, status = $4, require_dpop = $5, updated_at = NOW()
         WHERE realm_id = $1 AND id = $2
         RETURNING id, realm_id, workspace_id, created_by_operator_id, name, client_type, status, token_endpoint_auth_method,
                   grant_types, require_pkce, require_dpop, created_at, updated_at",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&name)
    .bind(status)
    .bind(input.require_dpop)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("client"))?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &realm_id,
            event_type: "client.updated",
            object_type: "client",
            object_id: &client_id,
            metadata: AuditMetadata {
                name: Some(name),
                status: Some(status.into()),
                ..AuditMetadata::default()
            },
        },
        context.audit_actor(),
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(row.into_model()?))
}

async fn fetch_client(
    pool: &sqlx::PgPool,
    realm_id: &str,
    client_id: &str,
) -> Result<ClientRow, KernelError> {
    sqlx::query_as::<_, ClientRow>(
        "SELECT id, realm_id, workspace_id, created_by_operator_id, name, client_type, status, token_endpoint_auth_method,
                grant_types, require_pkce, require_dpop, created_at, updated_at
         FROM oauth_clients WHERE realm_id = $1 AND id = $2",
    )
    .bind(realm_id)
    .bind(client_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| KernelError::not_found("client"))
}

#[derive(FromRow)]
struct RedirectRow {
    id: String,
    client_id: String,
    redirect_uri: String,
    created_at: DateTime<Utc>,
}

impl From<RedirectRow> for RedirectUri {
    fn from(row: RedirectRow) -> Self {
        Self {
            id: row.id,
            client_id: row.client_id,
            redirect_uri: row.redirect_uri,
            created_at: timestamp(row.created_at),
        }
    }
}

async fn add_redirect_uri(
    State(state): State<AppState>,
    Path((realm_id, client_id)): Path<(String, String)>,
    Extension(context): Extension<ManagementContext>,
    Json(input): Json<AddRedirectUriRequest>,
) -> Result<(StatusCode, Json<RedirectUri>), KernelError> {
    validate_redirect_uri(&input.redirect_uri)?;
    let id = new_id("rdu");
    let mut transaction = state.db().begin().await?;
    require_client_permission_in_transaction(
        &mut transaction,
        &context,
        "client_manage",
        &realm_id,
        &client_id,
    )
    .await?;
    let row = sqlx::query_as::<_, RedirectRow>(
        "INSERT INTO client_redirect_uris (id, realm_id, client_id, redirect_uri)
         VALUES ($1, $2, $3, $4)
         RETURNING id, client_id, redirect_uri, created_at",
    )
    .bind(&id)
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&input.redirect_uri)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "redirect URI already registered"))?;
    append_related_audit(
        &mut transaction,
        &context,
        &realm_id,
        "client.redirect_uri.added",
        "redirect_uri",
        &id,
        &client_id,
    )
    .await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(row.into())))
}

async fn list_redirect_uris(
    State(state): State<AppState>,
    Path((realm_id, client_id)): Path<(String, String)>,
) -> Result<Json<Vec<RedirectUri>>, KernelError> {
    fetch_client(state.db(), &realm_id, &client_id).await?;
    let rows = sqlx::query_as::<_, RedirectRow>(
        "SELECT id, client_id, redirect_uri, created_at
         FROM client_redirect_uris WHERE realm_id = $1 AND client_id = $2
         ORDER BY created_at, id",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .fetch_all(state.db())
    .await?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

async fn remove_redirect_uri(
    State(state): State<AppState>,
    Path((realm_id, client_id, redirect_id)): Path<(String, String, String)>,
    Extension(context): Extension<ManagementContext>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_client_permission_in_transaction(
        &mut transaction,
        &context,
        "client_manage",
        &realm_id,
        &client_id,
    )
    .await?;
    let result = sqlx::query(
        "DELETE FROM client_redirect_uris
         WHERE realm_id = $1 AND client_id = $2 AND id = $3",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&redirect_id)
    .execute(&mut *transaction)
    .await?;
    if result.rows_affected() == 0 {
        return Err(KernelError::not_found("redirect URI"));
    }
    append_related_audit(
        &mut transaction,
        &context,
        &realm_id,
        "client.redirect_uri.removed",
        "redirect_uri",
        &redirect_id,
        &client_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(FromRow)]
struct CredentialRow {
    id: String,
    client_id: String,
    status: String,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
}

impl CredentialRow {
    fn into_model(self) -> Result<ClientCredentialMetadata, KernelError> {
        Ok(ClientCredentialMetadata {
            id: self.id,
            client_id: self.client_id,
            status: lifecycle(&self.status)?,
            created_at: timestamp(self.created_at),
            expires_at: self.expires_at.map(timestamp),
            revoked_at: self.revoked_at.map(timestamp),
        })
    }
}

async fn create_client_secret(
    State(state): State<AppState>,
    Path((realm_id, client_id)): Path<(String, String)>,
    Extension(context): Extension<ManagementContext>,
    Json(input): Json<CreateClientSecretRequest>,
) -> Result<(StatusCode, Json<CreatedClientSecret>), KernelError> {
    let client = fetch_client(state.db(), &realm_id, &client_id).await?;
    if client.client_type != "confidential" {
        return Err(KernelError::validation(
            "public clients cannot have client secrets",
        ));
    }
    let expires_at = parse_optional_future_time(input.expires_at.as_deref(), state.now())?;
    let id = new_id("crd");
    let mut random = [0_u8; 32];
    state.fill_random(&mut random)?;
    let secret = format!("{id}.{}", URL_SAFE_NO_PAD.encode(random));
    let verifier = client_secret_verifier(&state, secret.as_bytes())?;
    let mut transaction = state.db().begin().await?;
    require_client_permission_in_transaction(
        &mut transaction,
        &context,
        "client_manage",
        &realm_id,
        &client_id,
    )
    .await?;
    let row = sqlx::query_as::<_, CredentialRow>(
        "INSERT INTO client_credentials
         (id, realm_id, client_id, secret_verifier, expires_at)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, client_id, status, created_at, expires_at, revoked_at",
    )
    .bind(&id)
    .bind(&realm_id)
    .bind(&client_id)
    .bind(verifier)
    .bind(expires_at)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "credential already exists"))?;
    append_related_audit(
        &mut transaction,
        &context,
        &realm_id,
        "client.credential.created",
        "client_credential",
        &id,
        &client_id,
    )
    .await?;
    transaction.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedClientSecret {
            credential: row.into_model()?,
            secret,
        }),
    ))
}

async fn list_client_credentials(
    State(state): State<AppState>,
    Path((realm_id, client_id)): Path<(String, String)>,
) -> Result<Json<Vec<ClientCredentialMetadata>>, KernelError> {
    fetch_client(state.db(), &realm_id, &client_id).await?;
    let rows = sqlx::query_as::<_, CredentialRow>(
        "SELECT id, client_id, status, created_at, expires_at, revoked_at
         FROM client_credentials WHERE realm_id = $1 AND client_id = $2
         ORDER BY created_at, id",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .fetch_all(state.db())
    .await?;
    let values = rows
        .into_iter()
        .map(CredentialRow::into_model)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(values))
}

async fn revoke_client_credential(
    State(state): State<AppState>,
    Path((realm_id, client_id, credential_id)): Path<(String, String, String)>,
    Extension(context): Extension<ManagementContext>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_client_permission_in_transaction(
        &mut transaction,
        &context,
        "client_manage",
        &realm_id,
        &client_id,
    )
    .await?;
    let result = sqlx::query(
        "UPDATE client_credentials
         SET status = 'disabled', revoked_at = COALESCE(revoked_at, NOW())
         WHERE realm_id = $1 AND client_id = $2 AND id = $3",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&credential_id)
    .execute(&mut *transaction)
    .await?;
    if result.rows_affected() == 0 {
        return Err(KernelError::not_found("client credential"));
    }
    append_related_audit(
        &mut transaction,
        &context,
        &realm_id,
        "client.credential.revoked",
        "client_credential",
        &credential_id,
        &client_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn verify_client_secret(
    state: &AppState,
    realm_id: &str,
    presented: &str,
) -> Result<bool, KernelError> {
    let Some((credential_id, _)) = presented.split_once('.') else {
        return Ok(false);
    };
    let verifier: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT secret_verifier FROM client_credentials
         WHERE realm_id = $1 AND id = $2 AND status = 'active' AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(realm_id)
    .bind(credential_id)
    .fetch_optional(state.db())
    .await?;
    let Some(verifier) = verifier else {
        return Ok(false);
    };
    let expected = client_secret_verifier(state, presented.as_bytes())?;
    Ok(subtle::ConstantTimeEq::ct_eq(expected.as_slice(), verifier.as_slice()).into())
}

fn client_secret_verifier(state: &AppState, secret: &[u8]) -> Result<Vec<u8>, KernelError> {
    let key = state
        .security()
        .client_secret_key
        .as_ref()
        .ok_or_else(|| KernelError::configuration("client-secret verifier is unavailable"))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key.expose_to_crypto())
        .map_err(|_| KernelError::Internal)?;
    mac.update(secret);
    Ok(mac.finalize().into_bytes().to_vec())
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

async fn create_resource_server(
    State(state): State<AppState>,
    Path(realm_id): Path<String>,
    Extension(context): Extension<ManagementContext>,
    Json(input): Json<CreateResourceServerRequest>,
) -> Result<(StatusCode, Json<ResourceServer>), KernelError> {
    let name = validate_name(&input.name)?;
    validate_audience(&input.audience)?;
    let id = new_id("res");
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(
        &mut transaction,
        &context,
        "resource_manage",
        Some(&realm_id),
    )
    .await?;
    ensure_realm(&mut transaction, &realm_id).await?;
    let row = sqlx::query_as::<_, ResourceRow>(
        "INSERT INTO resource_servers
         (id, realm_id, workspace_id, created_by_operator_id, created_by_account_id,
          created_by_workspace_user_id, name, audience, token_profile, require_dpop)
         SELECT $1,r.id,r.workspace_id,$3,$4,$5,$6,$7,'jwt',$8 FROM realms r WHERE r.id=$2
         RETURNING id, realm_id, workspace_id, created_by_operator_id, name, audience, status, token_profile, require_dpop,
                   created_at, updated_at",
    )
    .bind(&id)
    .bind(&realm_id)
    .bind(context.operator_id.as_deref())
    .bind(context.account_id.as_deref())
    .bind(context.workspace_user_id.as_deref())
    .bind(&name)
    .bind(&input.audience)
    .bind(input.require_dpop)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "resource audience already exists"))?;
    append_named_audit(
        &mut transaction,
        &context,
        &realm_id,
        "resource_server.created",
        "resource_server",
        &id,
        &name,
    )
    .await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(row.into_model()?)))
}

async fn get_resource_server(
    State(state): State<AppState>,
    Path((realm_id, resource_id)): Path<(String, String)>,
) -> Result<Json<ResourceServer>, KernelError> {
    let row = fetch_resource(state.db(), &realm_id, &resource_id).await?;
    Ok(Json(row.into_model()?))
}

async fn update_resource_server(
    State(state): State<AppState>,
    Path((realm_id, resource_id)): Path<(String, String)>,
    Extension(context): Extension<ManagementContext>,
    Json(input): Json<UpdateResourceServerRequest>,
) -> Result<Json<ResourceServer>, KernelError> {
    let name = validate_name(&input.name)?;
    let status = lifecycle_value(input.status);
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(
        &mut transaction,
        &context,
        "resource_manage",
        Some(&realm_id),
    )
    .await?;
    let row = sqlx::query_as::<_, ResourceRow>(
        "UPDATE resource_servers
         SET name = $3, status = $4, require_dpop = $5, updated_at = NOW()
         WHERE realm_id = $1 AND id = $2
         RETURNING id, realm_id, workspace_id, created_by_operator_id, name, audience, status, token_profile, require_dpop,
                   created_at, updated_at",
    )
    .bind(&realm_id)
    .bind(&resource_id)
    .bind(&name)
    .bind(status)
    .bind(input.require_dpop)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("resource server"))?;
    append_named_audit(
        &mut transaction,
        &context,
        &realm_id,
        "resource_server.updated",
        "resource_server",
        &resource_id,
        &name,
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(row.into_model()?))
}

async fn fetch_resource(
    pool: &sqlx::PgPool,
    realm_id: &str,
    resource_id: &str,
) -> Result<ResourceRow, KernelError> {
    sqlx::query_as::<_, ResourceRow>(
        "SELECT id, realm_id, workspace_id, created_by_operator_id, name, audience, status, token_profile, require_dpop,
                created_at, updated_at
         FROM resource_servers WHERE realm_id = $1 AND id = $2",
    )
    .bind(realm_id)
    .bind(resource_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| KernelError::not_found("resource server"))
}

#[derive(FromRow)]
struct ScopeRow {
    id: String,
    realm_id: String,
    workspace_id: String,
    created_by_operator_id: Option<String>,
    resource_server_id: String,
    name: String,
    description: String,
    created_at: DateTime<Utc>,
}

impl From<ScopeRow> for Scope {
    fn from(row: ScopeRow) -> Self {
        Self {
            id: row.id,
            realm_id: row.realm_id,
            workspace_id: row.workspace_id,
            created_by_operator_id: row.created_by_operator_id,
            resource_server_id: row.resource_server_id,
            name: row.name,
            description: row.description,
            created_at: timestamp(row.created_at),
        }
    }
}

async fn create_scope(
    State(state): State<AppState>,
    Path((realm_id, resource_id)): Path<(String, String)>,
    Extension(context): Extension<ManagementContext>,
    Json(input): Json<CreateScopeRequest>,
) -> Result<(StatusCode, Json<Scope>), KernelError> {
    validate_scope_name(&input.name)?;
    let description = input.description.trim();
    if description.is_empty() || description.len() > 500 {
        return Err(KernelError::validation(
            "scope description must contain between 1 and 500 characters",
        ));
    }
    let id = new_id("scp");
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(
        &mut transaction,
        &context,
        "resource_manage",
        Some(&realm_id),
    )
    .await?;
    let row = sqlx::query_as::<_, ScopeRow>(
        "INSERT INTO scopes (id, realm_id, workspace_id, created_by_operator_id,
                             created_by_account_id, created_by_workspace_user_id,
                             resource_server_id, name, description)
         SELECT $1,s.realm_id,s.workspace_id,$4,$5,$6,s.id,$7,$8 FROM resource_servers s
         WHERE s.realm_id=$2 AND s.id=$3
         RETURNING id, realm_id, workspace_id, created_by_operator_id, resource_server_id, name, description, created_at",
    )
    .bind(&id)
    .bind(&realm_id)
    .bind(&resource_id)
    .bind(context.operator_id.as_deref())
    .bind(context.account_id.as_deref())
    .bind(context.workspace_user_id.as_deref())
    .bind(&input.name)
    .bind(description)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "scope already exists"))?;
    append_related_audit(
        &mut transaction,
        &context,
        &realm_id,
        "scope.created",
        "scope",
        &id,
        &resource_id,
    )
    .await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(row.into())))
}

async fn list_scopes(
    State(state): State<AppState>,
    Path((realm_id, resource_id)): Path<(String, String)>,
) -> Result<Json<Vec<Scope>>, KernelError> {
    fetch_resource(state.db(), &realm_id, &resource_id).await?;
    let rows = sqlx::query_as::<_, ScopeRow>(
        "SELECT id, realm_id, workspace_id, created_by_operator_id, resource_server_id, name, description, created_at
         FROM scopes WHERE realm_id = $1 AND resource_server_id = $2
         ORDER BY name, id",
    )
    .bind(&realm_id)
    .bind(&resource_id)
    .fetch_all(state.db())
    .await?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

async fn allow_client_scope(
    State(state): State<AppState>,
    Path((realm_id, client_id, scope_id)): Path<(String, String, String)>,
    Extension(context): Extension<ManagementContext>,
) -> Result<(StatusCode, Json<ClientAllowedScope>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_client_permission_in_transaction(
        &mut transaction,
        &context,
        "client_manage",
        &realm_id,
        &client_id,
    )
    .await?;
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO client_allowed_scopes (realm_id, client_id, scope_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (realm_id, client_id, scope_id)
         DO UPDATE SET client_id = EXCLUDED.client_id
         RETURNING created_at",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&scope_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "client or scope not found"))?;
    append_related_audit(
        &mut transaction,
        &context,
        &realm_id,
        "client.scope.allowed",
        "client",
        &client_id,
        &scope_id,
    )
    .await?;
    transaction.commit().await?;
    Ok((
        StatusCode::OK,
        Json(ClientAllowedScope {
            client_id,
            scope_id,
            created_at: timestamp(created_at),
        }),
    ))
}

async fn remove_client_scope(
    State(state): State<AppState>,
    Path((realm_id, client_id, scope_id)): Path<(String, String, String)>,
    Extension(context): Extension<ManagementContext>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_client_permission_in_transaction(
        &mut transaction,
        &context,
        "client_manage",
        &realm_id,
        &client_id,
    )
    .await?;
    let result = sqlx::query(
        "DELETE FROM client_allowed_scopes
         WHERE realm_id = $1 AND client_id = $2 AND scope_id = $3",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&scope_id)
    .execute(&mut *transaction)
    .await?;
    if result.rows_affected() == 0 {
        return Err(KernelError::not_found("client scope assignment"));
    }
    append_related_audit(
        &mut transaction,
        &context,
        &realm_id,
        "client.scope.removed",
        "client",
        &client_id,
        &scope_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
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
            algorithm: if self.algorithm == "ES256" {
                SigningAlgorithm::Es256
            } else {
                return Err(KernelError::Internal);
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

async fn create_signing_key(
    State(state): State<AppState>,
    Path(realm_id): Path<String>,
    Extension(context): Extension<ManagementContext>,
    Json(input): Json<CreateSigningKeyRequest>,
) -> Result<(StatusCode, Json<SigningKeyMetadata>), KernelError> {
    if input.algorithm != SigningAlgorithm::Es256 {
        return Err(KernelError::validation("only ES256 is currently allowed"));
    }
    let backend = state
        .key_backend()
        .ok_or_else(|| KernelError::configuration("signing backend is unavailable"))?;
    let id = new_id("key");
    let kid = new_id("kid");
    let generated = backend.generate_es256(&kid)?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "keys_rotate", Some(&realm_id))
        .await?;
    ensure_realm(&mut transaction, &realm_id).await?;
    let row = sqlx::query_as::<_, SigningKeyRow>(
        "INSERT INTO signing_keys
         (id, realm_id, kid, algorithm, status, public_jwk, encrypted_private_key,
          encryption_nonce, backend_ref, not_before)
         VALUES ($1, $2, $3, 'ES256', 'staged', $4, $5, $6, $7, NOW())
         RETURNING id, realm_id, kid, algorithm, status, public_jwk, not_before,
                   sign_until, verify_until, created_at",
    )
    .bind(&id)
    .bind(&realm_id)
    .bind(&kid)
    .bind(generated.public_jwk)
    .bind(generated.encrypted_private_key)
    .bind(generated.encryption_nonce.as_slice())
    .bind(generated.backend_ref)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "signing key already exists"))?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &realm_id,
            event_type: "signing_key.generated",
            object_type: "signing_key",
            object_id: &id,
            metadata: AuditMetadata {
                algorithm: Some("ES256".into()),
                status: Some("staged".into()),
                ..AuditMetadata::default()
            },
        },
        context.audit_actor(),
    )
    .await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(row.into_model()?)))
}

async fn activate_signing_key(
    State(state): State<AppState>,
    Path((realm_id, key_id)): Path<(String, String)>,
    Extension(context): Extension<ManagementContext>,
) -> Result<Json<SigningKeyMetadata>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "keys_rotate", Some(&realm_id))
        .await?;
    lock_realm(&mut transaction, &realm_id).await?;
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM signing_keys WHERE realm_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&realm_id)
    .bind(&key_id)
    .fetch_optional(&mut *transaction)
    .await?;
    match status.as_deref() {
        None => return Err(KernelError::not_found("signing key")),
        Some("staged") => {}
        _ => {
            return Err(KernelError::conflict(
                "only a staged signing key can be activated",
            ));
        }
    }
    sqlx::query(
        "UPDATE signing_keys
         SET status = 'retiring', sign_until = NOW(),
             verify_until = NOW() + INTERVAL '65 minutes'
         WHERE realm_id = $1 AND algorithm = 'ES256' AND status = 'active'",
    )
    .bind(&realm_id)
    .execute(&mut *transaction)
    .await?;
    let row = sqlx::query_as::<_, SigningKeyRow>(
        "UPDATE signing_keys SET status = 'active', sign_until = NULL, verify_until = NULL
         WHERE realm_id = $1 AND id = $2
         RETURNING id, realm_id, kid, algorithm, status, public_jwk, not_before,
                   sign_until, verify_until, created_at",
    )
    .bind(&realm_id)
    .bind(&key_id)
    .fetch_one(&mut *transaction)
    .await?;
    increment_key_revision(&mut transaction, &realm_id).await?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &realm_id,
            event_type: "signing_key.activated",
            object_type: "signing_key",
            object_id: &key_id,
            metadata: AuditMetadata {
                algorithm: Some("ES256".into()),
                status: Some("active".into()),
                ..AuditMetadata::default()
            },
        },
        context.audit_actor(),
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(row.into_model()?))
}

async fn retire_signing_key(
    State(state): State<AppState>,
    Path((realm_id, key_id)): Path<(String, String)>,
    Extension(context): Extension<ManagementContext>,
) -> Result<Json<SigningKeyMetadata>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "keys_rotate", Some(&realm_id))
        .await?;
    lock_realm(&mut transaction, &realm_id).await?;
    let row = sqlx::query_as::<_, SigningKeyRow>(
        "UPDATE signing_keys SET status = 'retired'
         WHERE realm_id = $1 AND id = $2 AND status = 'retiring'
           AND verify_until IS NOT NULL AND verify_until <= NOW()
         RETURNING id, realm_id, kid, algorithm, status, public_jwk, not_before,
                   sign_until, verify_until, created_at",
    )
    .bind(&realm_id)
    .bind(&key_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(row) = row else {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM signing_keys WHERE realm_id = $1 AND id = $2)",
        )
        .bind(&realm_id)
        .bind(&key_id)
        .fetch_one(&mut *transaction)
        .await?;
        return Err(if exists {
            KernelError::conflict("signing key cannot retire before its verification window")
        } else {
            KernelError::not_found("signing key")
        });
    };
    increment_key_revision(&mut transaction, &realm_id).await?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id: &realm_id,
            event_type: "signing_key.retired",
            object_type: "signing_key",
            object_id: &key_id,
            metadata: AuditMetadata {
                algorithm: Some("ES256".into()),
                status: Some("retired".into()),
                ..AuditMetadata::default()
            },
        },
        context.audit_actor(),
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(row.into_model()?))
}

async fn ensure_realm(
    transaction: &mut Transaction<'_, Postgres>,
    realm_id: &str,
) -> Result<(), KernelError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realms WHERE id = $1)")
        .bind(realm_id)
        .fetch_one(&mut **transaction)
        .await?;
    if exists {
        Ok(())
    } else {
        Err(KernelError::not_found("realm"))
    }
}

async fn lock_realm(
    transaction: &mut Transaction<'_, Postgres>,
    realm_id: &str,
) -> Result<(), KernelError> {
    let found: Option<String> =
        sqlx::query_scalar("SELECT id FROM realms WHERE id = $1 FOR UPDATE")
            .bind(realm_id)
            .fetch_optional(&mut **transaction)
            .await?;
    found
        .map(|_| ())
        .ok_or_else(|| KernelError::not_found("realm"))
}

async fn increment_key_revision(
    transaction: &mut Transaction<'_, Postgres>,
    realm_id: &str,
) -> Result<(), KernelError> {
    sqlx::query("UPDATE realms SET key_set_revision = key_set_revision + 1 WHERE id = $1")
        .bind(realm_id)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

async fn append_named_audit(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    realm_id: &str,
    event_type: &str,
    object_type: &str,
    object_id: &str,
    name: &str,
) -> Result<(), KernelError> {
    audit::append_with_actor(
        transaction,
        AuditEvent {
            realm_id,
            event_type,
            object_type,
            object_id,
            metadata: AuditMetadata {
                name: Some(name.into()),
                ..AuditMetadata::default()
            },
        },
        context.audit_actor(),
    )
    .await
}

async fn append_related_audit(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    realm_id: &str,
    event_type: &str,
    object_type: &str,
    object_id: &str,
    related_id: &str,
) -> Result<(), KernelError> {
    audit::append_with_actor(
        transaction,
        AuditEvent {
            realm_id,
            event_type,
            object_type,
            object_id,
            metadata: AuditMetadata {
                related_id: Some(related_id.into()),
                ..AuditMetadata::default()
            },
        },
        context.audit_actor(),
    )
    .await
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

fn lifecycle_value(value: LifecycleStatus) -> &'static str {
    match value {
        LifecycleStatus::Active => "active",
        LifecycleStatus::Disabled => "disabled",
    }
}

fn client_type(value: &str) -> Result<OAuthClientType, KernelError> {
    match value {
        "public" => Ok(OAuthClientType::Public),
        "confidential" => Ok(OAuthClientType::Confidential),
        _ => Err(KernelError::Internal),
    }
}

fn client_type_value(value: OAuthClientType) -> &'static str {
    match value {
        OAuthClientType::Public => "public",
        OAuthClientType::Confidential => "confidential",
    }
}

fn auth_method(value: &str) -> Result<ClientAuthMethod, KernelError> {
    match value {
        "none" => Ok(ClientAuthMethod::None),
        "client_secret_basic" => Ok(ClientAuthMethod::ClientSecretBasic),
        "private_key_jwt" => Ok(ClientAuthMethod::PrivateKeyJwt),
        _ => Err(KernelError::Internal),
    }
}

fn auth_method_value(value: ClientAuthMethod) -> &'static str {
    match value {
        ClientAuthMethod::None => "none",
        ClientAuthMethod::ClientSecretBasic => "client_secret_basic",
        ClientAuthMethod::PrivateKeyJwt => "private_key_jwt",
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

#[cfg(test)]
mod tests {
    use super::client_secret_verifier;
    use crate::AppState;

    #[tokio::test]
    async fn verifier_is_stable_and_does_not_equal_secret() {
        let state = AppState::test_without_database();
        let first = client_secret_verifier(&state, b"secret").unwrap();
        let second = client_secret_verifier(&state, b"secret").unwrap();
        assert_eq!(first, second);
        assert_ne!(first, b"secret");
    }
}
