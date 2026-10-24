//! Recoverable credentials are encrypted with immutable, authenticated ownership context.
//! This internal interface never exposes plaintext through an administrative response.
use crate::{
    error::KernelError,
    kms::{KmsTransport, unavailable},
};
use async_trait::async_trait;
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) struct SecretContext {
    pub plane: String,
    pub realm_id: Option<String>,
    pub purpose: String,
    pub record_id: String,
    pub version: i64,
}
impl SecretContext {
    fn fields(&self) -> Result<BTreeMap<String, String>, KernelError> {
        if !matches!(
            (self.plane.as_str(), self.realm_id.as_deref()),
            ("management", None) | ("application", Some(_))
        ) || self.realm_id.as_ref().is_some_and(String::is_empty)
            || self.record_id.is_empty()
            || self.version < 1
            || !valid_purpose(&self.purpose)
        {
            return Err(unavailable());
        }
        Ok(BTreeMap::from([
            ("auth360_plane".into(), self.plane.clone()),
            (
                "auth360_realm".into(),
                self.realm_id.clone().unwrap_or_default(),
            ),
            ("auth360_purpose".into(), self.purpose.clone()),
            ("auth360_record".into(), self.record_id.clone()),
            ("auth360_version".into(), self.version.to_string()),
        ]))
    }
    fn aad(&self) -> Result<Vec<u8>, KernelError> {
        serde_json::to_vec(&self.fields()?).map_err(|_| unavailable())
    }
    fn kms_context(&self) -> Result<crate::kms::Context, KernelError> {
        Ok(self.fields()?.into_iter().collect())
    }
}
pub(crate) fn valid_purpose(purpose: &str) -> bool {
    matches!(
        purpose,
        "provider_client_secret"
            | "oauth_refresh_token"
            | "api_key"
            | "bearer_token"
            | "basic_auth"
            | "mfa_seed"
    )
}

pub(crate) struct Envelope {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub encrypted_data_key: Vec<u8>,
    pub wrapping_key_ref: String,
}
#[async_trait]
pub(crate) trait SecretStore: Send + Sync {
    async fn seal(&self, context: &SecretContext, value: &[u8]) -> Result<Envelope, KernelError>;
    async fn open(
        &self,
        context: &SecretContext,
        envelope: &Envelope,
    ) -> Result<Zeroizing<Vec<u8>>, KernelError>;
    async fn rewrap(
        &self,
        context: &SecretContext,
        envelope: &Envelope,
    ) -> Result<Envelope, KernelError>;
}
pub(crate) struct EnvelopeStore {
    pub transport: Arc<dyn KmsTransport>,
    pub keys: Vec<String>,
}
// Local-only envelope wrapping; never selected as a fallback for configured KMS.
pub(crate) const LOCAL_WRAPPING_KEY: &str = "local-dev-provider-envelope-v1";
pub(crate) struct LocalWrapping(pub crate::config::SecretKey);
fn local_aad(context: crate::kms::Context) -> Result<Vec<u8>, KernelError> {
    let sorted: BTreeMap<_, _> = context.into_iter().collect();
    serde_json::to_vec(&(LOCAL_WRAPPING_KEY, sorted)).map_err(|_| unavailable())
}
#[async_trait]
impl KmsTransport for LocalWrapping {
    async fn public_key(&self, _: &str) -> Result<Vec<u8>, KernelError> {
        Err(unavailable())
    }
    async fn sign(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, KernelError> {
        Err(unavailable())
    }
    async fn wrapping_ready(&self, key: &str) -> Result<(), KernelError> {
        if key == LOCAL_WRAPPING_KEY {
            Ok(())
        } else {
            Err(unavailable())
        }
    }
    async fn wrap(
        &self,
        key: &str,
        plain: &[u8],
        context: crate::kms::Context,
    ) -> Result<Vec<u8>, KernelError> {
        self.wrapping_ready(key).await?;
        let mut nonce = [0; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| unavailable())?;
        let mut encrypted = Zeroizing::new(plain.to_vec());
        cipher(self.0.expose_to_crypto())?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(local_aad(context)?),
                &mut *encrypted,
            )
            .map_err(|_| unavailable())?;
        Ok([nonce.as_slice(), encrypted.as_slice()].concat())
    }
    async fn unwrap(
        &self,
        key: &str,
        encrypted: &[u8],
        context: crate::kms::Context,
    ) -> Result<Zeroizing<Vec<u8>>, KernelError> {
        self.wrapping_ready(key).await?;
        if encrypted.len() < 28 {
            return Err(unavailable());
        }
        let nonce: [u8; 12] = encrypted[..12].try_into().map_err(|_| unavailable())?;
        let mut plain = Zeroizing::new(encrypted[12..].to_vec());
        let len = cipher(self.0.expose_to_crypto())?
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(local_aad(context)?),
                &mut plain,
            )
            .map_err(|_| unavailable())?
            .len();
        plain.truncate(len);
        Ok(plain)
    }
    async fn rewrap(
        &self,
        old: &str,
        new: &str,
        encrypted: &[u8],
        context: crate::kms::Context,
    ) -> Result<Vec<u8>, KernelError> {
        let plain = self.unwrap(old, encrypted, context.clone()).await?;
        self.wrap(new, &plain, context).await
    }
}
fn cipher(key: &[u8]) -> Result<LessSafeKey, KernelError> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| unavailable())?,
    ))
}
#[async_trait]
impl SecretStore for EnvelopeStore {
    async fn seal(&self, context: &SecretContext, value: &[u8]) -> Result<Envelope, KernelError> {
        if value.is_empty() || value.len() > 65536 {
            return Err(KernelError::field_validation(
                "value",
                "provide between 1 and 65536 bytes",
            ));
        }
        let reference = self.keys.first().ok_or_else(unavailable)?;
        let mut key = Zeroizing::new(vec![0u8; 32]);
        let mut nonce = [0; 12];
        SystemRandom::new()
            .fill(&mut key)
            .map_err(|_| unavailable())?;
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| unavailable())?;
        let encrypted_data_key = self
            .transport
            .wrap(reference, &key, context.kms_context()?)
            .await?;
        let mut ciphertext = Zeroizing::new(value.to_vec());
        cipher(&key)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context.aad()?),
                &mut *ciphertext,
            )
            .map_err(|_| unavailable())?;
        Ok(Envelope {
            ciphertext: std::mem::take(&mut *ciphertext),
            nonce: nonce.to_vec(),
            encrypted_data_key,
            wrapping_key_ref: reference.clone(),
        })
    }
    async fn open(
        &self,
        context: &SecretContext,
        envelope: &Envelope,
    ) -> Result<Zeroizing<Vec<u8>>, KernelError> {
        if !self.keys.contains(&envelope.wrapping_key_ref) {
            return Err(unavailable());
        }
        let key = self
            .transport
            .unwrap(
                &envelope.wrapping_key_ref,
                &envelope.encrypted_data_key,
                context.kms_context()?,
            )
            .await?;
        let nonce: [u8; 12] = envelope
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| unavailable())?;
        let mut plaintext = Zeroizing::new(envelope.ciphertext.clone());
        let len = cipher(&key)?
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context.aad()?),
                &mut plaintext,
            )
            .map_err(|_| unavailable())?
            .len();
        plaintext.truncate(len);
        Ok(plaintext)
    }
    async fn rewrap(
        &self,
        context: &SecretContext,
        envelope: &Envelope,
    ) -> Result<Envelope, KernelError> {
        if !self.keys.contains(&envelope.wrapping_key_ref) {
            return Err(unavailable());
        }
        let reference = self.keys.first().ok_or_else(unavailable)?;
        let encrypted_data_key = self
            .transport
            .rewrap(
                &envelope.wrapping_key_ref,
                reference,
                &envelope.encrypted_data_key,
                context.kms_context()?,
            )
            .await?;
        Ok(Envelope {
            ciphertext: envelope.ciphertext.clone(),
            nonce: envelope.nonce.clone(),
            encrypted_data_key,
            wrapping_key_ref: reference.clone(),
        })
    }
}

use crate::{
    AppState,
    context::ManagementRequestContext,
    contracts::{permissions::ConsolePermission, secrets::SecretInput},
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditMetadata, AuditTarget},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    routing::{get, post},
};
use sqlx::{Postgres, Transaction};

pub(crate) fn router() -> Router<AppState> {
    routes("/tenants/{tenant_id}/realms/{realm_id}")
}
pub(crate) fn standalone_router() -> Router<AppState> {
    routes("/realm/{realm_id}")
}
fn routes(prefix: &str) -> Router<AppState> {
    Router::new()
        .route(
            &format!("{prefix}/secrets"),
            get(list_secrets).post(create_secret),
        )
        .route(
            &format!("{prefix}/secrets/{{secret_id}}"),
            get(read_secret).patch(replace_secret),
        )
        .route(
            &format!("{prefix}/secrets/{{secret_id}}/rewrap"),
            post(rewrap_secret),
        )
        .route(
            &format!("{prefix}/secrets/{{secret_id}}/retire"),
            post(retire_secret),
        )
        .route(&format!("{prefix}/custody"), get(custody_metadata))
}
#[derive(serde::Deserialize)]
struct CustodyPath {
    tenant_id: Option<String>,
    realm_id: String,
    #[serde(default)]
    secret_id: String,
}
#[derive(serde::Deserialize, utoipa::ToSchema)]
struct CreateSecret {
    label: String,
    purpose: String,
    value: SecretInput,
}
#[derive(serde::Deserialize, utoipa::ToSchema)]
struct ReplaceSecret {
    expected_revision: i64,
    value: SecretInput,
}
#[derive(serde::Deserialize, utoipa::ToSchema)]
struct SecretRevision {
    expected_revision: i64,
}
#[derive(serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct SecretMetadata {
    id: String,
    label: String,
    purpose: String,
    active_version: i64,
    revision: i64,
    status: String,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}
impl SecretMetadata {
    fn context(&self, realm: &str) -> SecretContext {
        SecretContext {
            plane: "application".into(),
            realm_id: Some(realm.into()),
            purpose: self.purpose.clone(),
            record_id: self.id.clone(),
            version: self.active_version,
        }
    }
    fn check_revision(&self, expected: i64) -> Result<(), KernelError> {
        if self.revision != expected {
            return Err(KernelError::revision_conflict(
                "credential changed; reload before retrying",
                self.revision,
            ));
        }
        if self.status != "active" {
            return Err(KernelError::conflict("credential is retired"));
        }
        Ok(())
    }
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct SecretDirectory {
    items: Vec<SecretMetadata>,
    next_cursor: Option<String>,
}
#[derive(serde::Deserialize, utoipa::IntoParams)]
struct SecretQuery {
    cursor: Option<String>,
    limit: Option<i64>,
}
#[derive(serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct CustodySigningKey {
    id: String,
    kid: String,
    backend_kind: String,
    status: String,
    not_before: chrono::DateTime<chrono::Utc>,
    verify_until: Option<chrono::DateTime<chrono::Utc>>,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct CustodyMetadata {
    signing_backend: String,
    secret_storage_available: bool,
    signing_keys: Vec<CustodySigningKey>,
}
async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    context: &ManagementRequestContext,
    path: &CustodyPath,
) -> Result<(), KernelError> {
    crate::realm_identity::require_realm_authority(
        tx,
        context,
        path.tenant_id.as_deref(),
        &path.realm_id,
        ConsolePermission::KeysRotate,
    )
    .await
}
async fn record(
    tx: &mut Transaction<'_, Postgres>,
    path: &CustodyPath,
    lock: bool,
) -> Result<SecretMetadata, KernelError> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    sqlx::query_as(&format!("SELECT id,label,purpose,active_version,revision,status,created_at,updated_at FROM encrypted_secret_records WHERE plane='application' AND realm_id=$1 AND id=$2{suffix}"))
        .bind(&path.realm_id).bind(&path.secret_id).fetch_optional(&mut **tx).await?.ok_or_else(||KernelError::not_found("credential"))
}
pub(crate) async fn envelope(
    tx: &mut Transaction<'_, Postgres>,
    context: &SecretContext,
) -> Result<Envelope, KernelError> {
    let row:(Vec<u8>,Vec<u8>,Vec<u8>,String)=sqlx::query_as("SELECT v.ciphertext,v.nonce,v.encrypted_data_key,v.wrapping_key_ref FROM encrypted_secret_versions v JOIN encrypted_secret_records r ON r.id=v.secret_id WHERE r.id=$1 AND r.plane=$2 AND v.plane=$2 AND v.realm_id IS NOT DISTINCT FROM $3 AND r.realm_id IS NOT DISTINCT FROM $3 AND r.purpose=$4 AND r.status='active' AND v.version=$5 AND r.active_version=v.version")
        .bind(&context.record_id).bind(&context.plane).bind(&context.realm_id).bind(&context.purpose).bind(context.version).fetch_optional(&mut **tx).await?.ok_or_else(||KernelError::not_found("credential"))?;
    Ok(Envelope {
        ciphertext: row.0,
        nonce: row.1,
        encrypted_data_key: row.2,
        wrapping_key_ref: row.3,
    })
}
pub(crate) async fn insert_version(
    tx: &mut Transaction<'_, Postgres>,
    context: &SecretContext,
    envelope: Envelope,
) -> Result<(), KernelError> {
    sqlx::query("INSERT INTO encrypted_secret_versions(secret_id,version,ciphertext,nonce,encrypted_data_key,wrapping_key_ref,plane,realm_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(&context.record_id).bind(context.version).bind(envelope.ciphertext).bind(envelope.nonce).bind(envelope.encrypted_data_key).bind(envelope.wrapping_key_ref).bind(&context.plane).bind(&context.realm_id).execute(&mut **tx).await?;
    Ok(())
}
async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    context: &ManagementRequestContext,
    path: &CustodyPath,
    event: &str,
    item: &SecretMetadata,
) -> Result<(), KernelError> {
    plane_audit::append(
        tx,
        AuditActor::management(context, path.tenant_id.as_deref()),
        AuditEvent::new(
            event,
            AuditTarget::new("encrypted_secret", &item.id).in_realm(&path.realm_id),
        )
        .with_metadata(
            AuditMetadata::new()
                .insert("revision", item.revision)?
                .insert("status", item.status.as_str())?,
        ),
    )
    .await
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/secrets", operation_id = "realm_list_secrets", tag = "Realm custody",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), SecretQuery),

    responses((status = 200, description = "Safe custody metadata", body = SecretDirectory), (status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 403, description = "Access denied", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Stale revision", body = crate::contracts::errors::ControlErrorResponse), (status = 503, description = "Custody unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn list_secrets(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(path): Path<CustodyPath>,
    Query(query): Query<SecretQuery>,
) -> Result<(HeaderMap, Json<SecretDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(&mut tx, &context, &path).await?;
    let limit = query.limit.unwrap_or(25);
    if !(1..=100).contains(&limit)
        || query
            .cursor
            .as_ref()
            .is_some_and(|c| c.len() > 128 || !c.starts_with("sec_"))
    {
        return Err(KernelError::validation(
            "invalid credential directory query",
        ));
    }
    let mut items:Vec<SecretMetadata>=sqlx::query_as("SELECT id,label,purpose,active_version,revision,status,created_at,updated_at FROM encrypted_secret_records WHERE plane='application' AND realm_id=$1 AND ($2::text IS NULL OR id>$2) ORDER BY id LIMIT $3").bind(&path.realm_id).bind(query.cursor).bind(limit+1).fetch_all(&mut *tx).await?;
    let more = items.len() > limit as usize;
    items.truncate(limit as usize);
    let next_cursor = if more {
        items.last().map(|item| item.id.clone())
    } else {
        None
    };
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(SecretDirectory { items, next_cursor }),
    ))
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/secrets/{secret_id}", operation_id = "realm_read_secret", tag = "Realm custody",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("secret_id" = String, Path)),

    responses((status = 200, description = "Safe custody metadata", body = SecretMetadata), (status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 403, description = "Access denied", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Stale revision", body = crate::contracts::errors::ControlErrorResponse), (status = 503, description = "Custody unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn read_secret(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(path): Path<CustodyPath>,
) -> Result<(HeaderMap, Json<SecretMetadata>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(&mut tx, &context, &path).await?;
    let item = record(&mut tx, &path, false).await?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/secrets", operation_id = "realm_create_secret", tag = "Realm custody",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),
    request_body = CreateSecret,
    responses((status = 200, description = "Safe custody metadata", body = SecretMetadata), (status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 403, description = "Access denied", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Stale revision", body = crate::contracts::errors::ControlErrorResponse), (status = 503, description = "Custody unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn create_secret(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(path): Path<CustodyPath>,
    Json(input): Json<CreateSecret>,
) -> Result<(HeaderMap, Json<SecretMetadata>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(&mut tx, &context, &path).await?;
    if input.label.trim().is_empty()
        || input.label.chars().count() > 120
        || !valid_purpose(&input.purpose)
    {
        return Err(KernelError::validation(
            "provide a label and supported credential purpose",
        ));
    }
    let value = Zeroizing::new(input.value.0);
    let store = state.custody.as_ref().ok_or_else(unavailable)?;
    let id = crate::domain::new_id("sec");
    let secret_context = SecretContext {
        plane: "application".into(),
        realm_id: Some(path.realm_id.clone()),
        purpose: input.purpose.clone(),
        record_id: id.clone(),
        version: 1,
    };
    let encrypted = store.seal(&secret_context, value.as_bytes()).await?;
    sqlx::query("INSERT INTO encrypted_secret_records(id,plane,realm_id,purpose,label) VALUES($1,'application',$2,$3,$4)").bind(&id).bind(&path.realm_id).bind(input.purpose).bind(input.label.trim()).execute(&mut *tx).await?;
    insert_version(&mut tx, &secret_context, encrypted).await?;
    let path = CustodyPath {
        secret_id: id,
        ..path
    };
    let item = record(&mut tx, &path, false).await?;
    audit(&mut tx, &context, &path, "secret.created", &item).await?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}

#[utoipa::path(patch, path = "/tenants/{tenant_id}/realms/{realm_id}/secrets/{secret_id}", operation_id = "realm_replace_secret", tag = "Realm custody",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("secret_id" = String, Path)),
    request_body = ReplaceSecret,
    responses((status = 200, description = "Safe custody metadata", body = SecretMetadata), (status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 403, description = "Access denied", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Stale revision", body = crate::contracts::errors::ControlErrorResponse), (status = 503, description = "Custody unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn replace_secret(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(path): Path<CustodyPath>,
    Json(input): Json<ReplaceSecret>,
) -> Result<(HeaderMap, Json<SecretMetadata>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(&mut tx, &context, &path).await?;
    let item = record(&mut tx, &path, true).await?;
    item.check_revision(input.expected_revision)?;
    let value = Zeroizing::new(input.value.0);
    let store = state.custody.as_ref().ok_or_else(unavailable)?;
    let mut secret_context = item.context(&path.realm_id);
    secret_context.version += 1;
    let encrypted = store.seal(&secret_context, value.as_bytes()).await?;
    insert_version(&mut tx, &secret_context, encrypted).await?;
    sqlx::query("UPDATE encrypted_secret_records SET active_version=active_version+1,revision=revision+1,updated_at=NOW() WHERE id=$1 AND realm_id=$2").bind(&path.secret_id).bind(&path.realm_id).execute(&mut *tx).await?;
    let item = record(&mut tx, &path, false).await?;
    audit(&mut tx, &context, &path, "secret.replaced", &item).await?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/secrets/{secret_id}/rewrap", operation_id = "realm_rewrap_secret", tag = "Realm custody",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("secret_id" = String, Path)),
    request_body = SecretRevision,
    responses((status = 200, description = "Safe custody metadata", body = SecretMetadata), (status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 403, description = "Access denied", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Stale revision", body = crate::contracts::errors::ControlErrorResponse), (status = 503, description = "Custody unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn rewrap_secret(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(path): Path<CustodyPath>,
    Json(input): Json<SecretRevision>,
) -> Result<(HeaderMap, Json<SecretMetadata>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(&mut tx, &context, &path).await?;
    let item = record(&mut tx, &path, true).await?;
    item.check_revision(input.expected_revision)?;
    let store = state.custody.as_ref().ok_or_else(unavailable)?;
    let secret_context = item.context(&path.realm_id);
    let encrypted = envelope(&mut tx, &secret_context).await?;
    // Verify the payload before changing its wrapping metadata; discard plaintext immediately.
    drop(store.open(&secret_context, &encrypted).await?);
    let wrapped = store.rewrap(&secret_context, &encrypted).await?;
    sqlx::query("UPDATE encrypted_secret_versions SET encrypted_data_key=$3,wrapping_key_ref=$4,wrapping_revision=wrapping_revision+1 WHERE secret_id=$1 AND version=$2").bind(&item.id).bind(item.active_version).bind(wrapped.encrypted_data_key).bind(wrapped.wrapping_key_ref).execute(&mut *tx).await?;
    sqlx::query("UPDATE encrypted_secret_records SET revision=revision+1,updated_at=NOW() WHERE id=$1 AND realm_id=$2").bind(&item.id).bind(&path.realm_id).execute(&mut *tx).await?;
    let item = record(&mut tx, &path, false).await?;
    audit(&mut tx, &context, &path, "secret.rewrapped", &item).await?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/secrets/{secret_id}/retire", operation_id = "realm_retire_secret", tag = "Realm custody",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("secret_id" = String, Path)),
    request_body = SecretRevision,
    responses((status = 200, description = "Safe custody metadata", body = SecretMetadata), (status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 403, description = "Access denied", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Stale revision", body = crate::contracts::errors::ControlErrorResponse), (status = 503, description = "Custody unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn retire_secret(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(path): Path<CustodyPath>,
    Json(input): Json<SecretRevision>,
) -> Result<(HeaderMap, Json<SecretMetadata>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(&mut tx, &context, &path).await?;
    let item = record(&mut tx, &path, true).await?;
    item.check_revision(input.expected_revision)?;
    sqlx::query("UPDATE encrypted_secret_records SET status='retired',revision=revision+1,updated_at=NOW() WHERE id=$1 AND realm_id=$2").bind(&item.id).bind(&path.realm_id).execute(&mut *tx).await?;
    let item = record(&mut tx, &path, false).await?;
    audit(&mut tx, &context, &path, "secret.retired", &item).await?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/custody", operation_id = "realm_custody_metadata", tag = "Realm custody",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),

    responses((status = 200, description = "Safe custody metadata", body = CustodyMetadata), (status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 403, description = "Access denied", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Stale revision", body = crate::contracts::errors::ControlErrorResponse), (status = 503, description = "Custody unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn custody_metadata(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(path): Path<CustodyPath>,
) -> Result<(HeaderMap, Json<CustodyMetadata>), KernelError> {
    let mut tx = state.db().begin().await?;
    authorize(&mut tx, &context, &path).await?;
    let signing_keys=sqlx::query_as("SELECT id,kid,backend_kind,status,not_before,verify_until FROM signing_keys WHERE realm_id=$1 ORDER BY created_at DESC LIMIT 100").bind(&path.realm_id).fetch_all(&mut *tx).await?;
    let signing_backend = if state.security.custody.is_some() {
        "aws_kms"
    } else if state.key_backend.is_some() {
        "local_dev"
    } else {
        "none"
    }
    .to_owned();
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(CustodyMetadata {
            signing_backend,
            secret_storage_available: state.custody.is_some(),
            signing_keys,
        }),
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::kms::Context;
    use p256::{
        ecdsa::{SigningKey, signature::hazmat::PrehashSigner},
        pkcs8::EncodePublicKey,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    pub(crate) struct FakeKms {
        pub fail: AtomicBool,
        signing: SigningKey,
    }
    impl Default for FakeKms {
        fn default() -> Self {
            Self {
                fail: AtomicBool::new(false),
                signing: SigningKey::from_slice(&[7; 32]).unwrap(),
            }
        }
    }
    impl FakeKms {
        fn check(&self) -> Result<(), KernelError> {
            if self.fail.load(Ordering::SeqCst) {
                Err(unavailable())
            } else {
                Ok(())
            }
        }
        fn aad(key: &str, ctx: Context) -> Vec<u8> {
            serde_json::to_vec(&(key, ctx.into_iter().collect::<BTreeMap<_, _>>())).unwrap()
        }
    }
    #[async_trait]
    impl KmsTransport for FakeKms {
        async fn public_key(&self, _: &str) -> Result<Vec<u8>, KernelError> {
            self.check()?;
            Ok(self
                .signing
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .as_bytes()
                .to_vec())
        }
        async fn sign(&self, _: &str, digest: &[u8]) -> Result<Vec<u8>, KernelError> {
            self.check()?;
            let sig: p256::ecdsa::Signature = self.signing.sign_prehash(digest).unwrap();
            Ok(sig.to_der().as_bytes().to_vec())
        }
        async fn wrap(
            &self,
            key: &str,
            plain: &[u8],
            ctx: Context,
        ) -> Result<Vec<u8>, KernelError> {
            self.check()?;
            let mut nonce = [0; 12];
            SystemRandom::new().fill(&mut nonce).unwrap();
            let mut out = plain.to_vec();
            cipher(&[21; 32])?
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(Self::aad(key, ctx)),
                    &mut out,
                )
                .unwrap();
            Ok([nonce.to_vec(), out].concat())
        }
        async fn unwrap(
            &self,
            key: &str,
            data: &[u8],
            ctx: Context,
        ) -> Result<Zeroizing<Vec<u8>>, KernelError> {
            self.check()?;
            if data.len() < 28 {
                return Err(unavailable());
            }
            let nonce = data[..12].try_into().unwrap();
            let mut out = Zeroizing::new(data[12..].to_vec());
            let len = cipher(&[21; 32])?
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(Self::aad(key, ctx)),
                    &mut out,
                )
                .map_err(|_| unavailable())?
                .len();
            out.truncate(len);
            Ok(out)
        }
        async fn rewrap(
            &self,
            old: &str,
            new: &str,
            data: &[u8],
            ctx: Context,
        ) -> Result<Vec<u8>, KernelError> {
            let plain = self.unwrap(old, data, ctx.clone()).await?;
            self.wrap(new, &plain, ctx).await
        }
        async fn wrapping_ready(&self, _: &str) -> Result<(), KernelError> {
            self.check()
        }
    }
    fn context() -> SecretContext {
        SecretContext {
            plane: "application".into(),
            realm_id: Some("rlm_test".into()),
            purpose: "api_key".into(),
            record_id: "sec_test".into(),
            version: 1,
        }
    }
    #[tokio::test]
    async fn configured_custody_readiness_fails_closed_on_outage() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:55432/postgres")
            .unwrap();
        let mut config = crate::config::SecurityConfig::for_tests("test");
        config.development_key_encryption_key = None;
        config.custody = Some(crate::custody_config::CustodyConfig {
            region: "us-east-1".into(),
            signing_keys: vec!["sign".into()],
            wrapping_keys: vec!["wrap".into()],
        });
        let mut state = AppState::from_config(pool, config);
        assert!(state.key_backend().is_none());
        assert!(state.custody_ready().await.is_err());
        let transport = Arc::new(FakeKms::default());
        state.custody = Some(Arc::new(EnvelopeStore {
            transport: transport.clone(),
            keys: vec!["wrap".into()],
        }));
        assert!(state.custody_ready().await.is_ok());
        transport.fail.store(true, Ordering::SeqCst);
        assert!(state.custody_ready().await.is_err());
        assert!(state.key_backend().is_none());
    }

    #[tokio::test]
    async fn envelope_authenticates_every_context_field_and_rewrap_preserves_value() {
        let transport = Arc::new(FakeKms::default());
        let old = EnvelopeStore {
            transport: transport.clone(),
            keys: vec!["old".into()],
        };
        let ctx = context();
        let encrypted = old.seal(&ctx, b"secret-canary").await.unwrap();
        assert!(
            !encrypted
                .ciphertext
                .windows(13)
                .any(|v| v == b"secret-canary")
        );
        assert_eq!(
            &*old.open(&ctx, &encrypted).await.unwrap(),
            b"secret-canary"
        );
        for index in 0..5 {
            let mut wrong = ctx.clone();
            match index {
                0 => {
                    wrong.plane = "management".into();
                    wrong.realm_id = None
                }
                1 => wrong.realm_id = Some("rlm_foreign".into()),
                2 => wrong.purpose = "bearer_token".into(),
                3 => wrong.record_id = "sec_foreign".into(),
                _ => wrong.version = 2,
            };
            assert!(old.open(&wrong, &encrypted).await.is_err());
        }
        let new = EnvelopeStore {
            transport: transport.clone(),
            keys: vec!["new".into(), "old".into()],
        };
        let mut rewrapped = new.rewrap(&ctx, &encrypted).await.unwrap();
        assert_eq!(rewrapped.ciphertext, encrypted.ciphertext);
        assert_eq!(
            &*new.open(&ctx, &rewrapped).await.unwrap(),
            b"secret-canary"
        );
        assert!(old.open(&ctx, &rewrapped).await.is_err());
        rewrapped.ciphertext[0] ^= 1;
        assert!(new.open(&ctx, &rewrapped).await.is_err());
        transport.fail.store(true, Ordering::SeqCst);
        assert!(new.seal(&ctx, b"secret-canary").await.is_err());
        let error = new.open(&ctx, &encrypted).await.err().unwrap().to_string();
        assert_eq!(error, "key custody is unavailable");
    }
    #[tokio::test]
    async fn kms_signatures_verify_against_public_jwk_and_fail_closed() {
        use crate::signing::{KeyBackend, KmsKeyBackend};
        use base64::Engine;
        let transport = Arc::new(FakeKms::default());
        let backend = KmsKeyBackend {
            transport: transport.clone(),
            keys: vec!["remote".into()],
        };
        let key = backend.generate_es256("kid-remote", &[]).await.unwrap();
        assert!(key.encrypted_private_key.is_empty());
        assert!(key.public_jwk.get("d").is_none());
        let mut public = vec![4];
        for field in ["x", "y"] {
            public.extend(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(key.public_jwk[field].as_str().unwrap())
                    .unwrap(),
            );
        }
        let signature = backend
            .sign_es256("remote", &[], &[], b"known.header.payload")
            .await
            .unwrap();
        assert_eq!(signature.len(), 64);
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &public)
            .verify(b"known.header.payload", &signature)
            .unwrap();
        assert!(
            backend
                .generate_es256("kid-other", &["remote".into()])
                .await
                .is_err()
        );
        assert!(
            backend
                .sign_es256("local-dev:key", &[], &[], b"msg")
                .await
                .is_err()
        );
        assert!(crate::signing::jose_signature(&[0; 64]).is_err());
        transport.fail.store(true, Ordering::SeqCst);
        assert!(
            backend
                .sign_es256("remote", &[], &[], b"msg")
                .await
                .is_err()
        );
    }
    async fn send(
        app: &axum::Router,
        method: axum::http::Method,
        uri: &str,
        session: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> axum::response::Response {
        use tower::ServiceExt;
        let mut request = axum::http::Request::builder().method(method).uri(uri);
        if let Some(session) = session {
            request = request.header("cookie", format!("auth360_management_session={session}"));
        }
        let body = if let Some(body) = body {
            request = request.header("content-type", "application/json");
            axum::body::Body::from(body.to_string())
        } else {
            axum::body::Body::empty()
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }
    #[sqlx::test(migrations = false)]
    async fn custody_http_is_scoped_redacted_and_serializes_replacement(pool: sqlx::PgPool) {
        use crate::management_identity::tests::{decode, signup};
        use axum::http::{Method, StatusCode};
        use serde_json::{Value, json};
        let mut migrator = sqlx::migrate!("./migrations");
        migrator.migrations = std::borrow::Cow::Owned(
            migrator
                .iter()
                .filter(|m| m.version < 20261021000007)
                .cloned()
                .collect(),
        );
        migrator.run(&pool).await.unwrap();
        sqlx::query("INSERT INTO realms(id,slug,name,issuer,security_config) VALUES('rlm_custody_upgrade','custody-upgrade','Upgrade fixture','https://upgrade.example','{}')").execute(&pool).await.unwrap();
        // Seed the old local representation before applying the additive upgrade.
        sqlx::query("INSERT INTO signing_keys(id,realm_id,kid,algorithm,status,public_jwk,encrypted_private_key,encryption_nonce,backend_ref,not_before) VALUES('key_legacy',$1,'legacy','ES256','retiring','{}',decode('deadbeef','hex'),decode(repeat('00',12),'hex'),'local-dev:legacy',NOW())").bind("rlm_custody_upgrade").execute(&pool).await.unwrap();
        sqlx::raw_sql(include_str!(
            "../migrations/20261021000007_production_key_and_secret_custody.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::raw_sql(include_str!(
            "../migrations/20261021000008_bind_secret_versions_to_owning_plane.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::raw_sql(include_str!(
            "../migrations/20261022000001_add_federated_authentication.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let communication = Arc::new(crate::communication::TestCommunication::default());
        let mut state = AppState::from_config(
            pool.clone(),
            crate::config::SecurityConfig::for_tests("test"),
        )
        .with_communication(communication.clone());
        state.custody = Some(Arc::new(EnvelopeStore {
            transport: Arc::new(FakeKms::default()),
            keys: vec!["new".into(), "old".into()],
        }));
        let app = crate::app(state);
        let verified = signup(&app, &communication, "custody@example.test").await;
        let session = verified["session_handle"].as_str().unwrap();
        let tenant = verified["tenant_id"].as_str().unwrap();
        let realm: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                Some(session),
                Some(json!({"slug":"custody","name":"Custody"})),
            )
            .await,
        )
        .await;
        let realm = realm["id"].as_str().unwrap();
        let base = format!("/tenants/{tenant}/realms/{realm}");
        let preserved: (String, Vec<u8>) = sqlx::query_as(
            "SELECT backend_kind,encrypted_private_key FROM signing_keys WHERE id='key_legacy'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            preserved,
            ("local_dev".into(), vec![0xde, 0xad, 0xbe, 0xef])
        );
        assert!(
            sqlx::query("UPDATE signing_keys SET backend_kind='aws_kms' WHERE id='key_legacy'")
                .execute(&pool)
                .await
                .is_err()
        );
        sqlx::query("INSERT INTO signing_keys(id,realm_id,kid,algorithm,status,public_jwk,backend_ref,not_before,backend_kind) VALUES('key_remote',$1,'remote','ES256','retiring','{}','arn:aws:kms:us-east-1:123456789012:key/test',NOW(),'aws_kms')").bind(realm).execute(&pool).await.unwrap();

        assert_eq!(
            send(&app, Method::GET, &format!("{base}/secrets"), None, None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let created:Value=decode(send(&app,Method::POST,&format!("{base}/secrets"),Some(session),Some(json!({"label":"Salesforce","purpose":"oauth_refresh_token","value":"sentinel-credential"}))).await).await;
        assert_eq!(created["active_version"], 1, "{created}");
        assert!(!created.to_string().contains("sentinel-credential"));
        assert!(created.get("ciphertext").is_none());
        let id = created["id"].as_str().unwrap();
        assert!(
            sqlx::query(
                "UPDATE encrypted_secret_versions SET realm_id='rlm_foreign' WHERE secret_id=$1"
            )
            .bind(id)
            .execute(&pool)
            .await
            .is_err()
        );
        assert!(sqlx::query("UPDATE encrypted_secret_versions SET plane='management',realm_id=NULL WHERE secret_id=$1").bind(id).execute(&pool).await.is_err());

        let uri = format!("{base}/secrets/{id}");
        let request = json!({"expected_revision":1,"value":"replacement-sentinel"});
        let (a, b) = tokio::join!(
            send(
                &app,
                Method::PATCH,
                &uri,
                Some(session),
                Some(request.clone())
            ),
            send(&app, Method::PATCH, &uri, Some(session), Some(request))
        );
        let mut statuses = vec![a.status().as_u16(), b.status().as_u16()];
        statuses.sort();
        assert_eq!(statuses, [200, 409]);
        let read: Value = decode(send(&app, Method::GET, &uri, Some(session), None).await).await;
        assert_eq!(read["active_version"], 2);
        assert_eq!(read["revision"], 2);
        let rewrapped: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("{uri}/rewrap"),
                Some(session),
                Some(json!({"expected_revision":2})),
            )
            .await,
        )
        .await;
        assert_eq!(rewrapped["active_version"], 2);
        assert_eq!(rewrapped["revision"], 3);
        let other = signup(&app, &communication, "foreign-custody@example.test").await;
        assert!(
            !send(
                &app,
                Method::GET,
                &uri,
                other["session_handle"].as_str(),
                None
            )
            .await
            .status()
            .is_success()
        );
        let mut tx = pool.begin().await.unwrap();
        let ctx = SecretContext {
            plane: "application".into(),
            realm_id: Some(realm.into()),
            purpose: "oauth_refresh_token".into(),
            record_id: id.into(),
            version: 2,
        };
        let encrypted = envelope(&mut tx, &ctx).await.unwrap();
        let store = EnvelopeStore {
            transport: Arc::new(FakeKms::default()),
            keys: vec!["new".into(), "old".into()],
        };
        assert_eq!(
            &*store.open(&ctx, &encrypted).await.unwrap(),
            b"replacement-sentinel"
        );
        tx.rollback().await.unwrap();
        assert_eq!(
            send(
                &app,
                Method::POST,
                &format!("{uri}/retire"),
                Some(session),
                Some(json!({"expected_revision":3}))
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send(
                &app,
                Method::PATCH,
                &uri,
                Some(session),
                Some(json!({"expected_revision":4,"value":"no resurrection"}))
            )
            .await
            .status(),
            StatusCode::CONFLICT
        );

        let mut config = crate::config::SecurityConfig::for_tests("test");
        config.deployment_mode = crate::config::DeploymentMode::Standalone;
        config.standalone_realm_slug = Some("custody".into());
        let mut standalone_state = AppState::from_config(pool.clone(), config);
        standalone_state.custody = Some(Arc::new(EnvelopeStore {
            transport: Arc::new(FakeKms::default()),
            keys: vec!["new".into()],
        }));
        let standalone = crate::app(standalone_state);
        let standalone_base = format!("/realm/{realm}");
        assert_eq!(
            send(
                &standalone,
                Method::GET,
                &format!("{standalone_base}/custody"),
                Some(session),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        sqlx::query("INSERT INTO user_role_mappings(id,user_id,role_id,realm_id) VALUES('urm_custody_standalone',$1,'rol_builtin_security_administrator',$2)").bind(verified["user_id"].as_str().unwrap()).bind(realm).execute(&pool).await.unwrap();
        let standalone_created: Value = decode(
            send(
                &standalone,
                Method::POST,
                &format!("{standalone_base}/secrets"),
                Some(session),
                Some(
                    json!({"label":"Standalone","purpose":"api_key","value":"standalone-sentinel"}),
                ),
            )
            .await,
        )
        .await;
        assert_eq!(
            standalone_created["active_version"], 1,
            "{standalone_created}"
        );
        let standalone_meta: Value = decode(
            send(
                &standalone,
                Method::GET,
                &format!(
                    "{standalone_base}/secrets/{}",
                    standalone_created["id"].as_str().unwrap()
                ),
                Some(session),
                None,
            )
            .await,
        )
        .await;
        assert!(!standalone_meta.to_string().contains("standalone-sentinel"));
        let audits: Vec<serde_json::Value> =
            sqlx::query_scalar("SELECT metadata FROM plane_audit_events WHERE target_id=$1")
                .bind(id)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(audits.len(), 4);
        for audit in audits {
            assert!(!audit.to_string().contains("sentinel"));
            assert!(audit.get("ciphertext").is_none());
        }
    }
}

#[cfg(test)]
mod local_envelope_tests {
    use super::*;
    #[tokio::test]
    async fn local_envelopes_survive_restart_and_reject_wrong_context_and_key() {
        let store = || EnvelopeStore {
            transport: Arc::new(LocalWrapping(crate::config::SecretKey::for_tests(31))),
            keys: vec![LOCAL_WRAPPING_KEY.into()],
        };
        let mut context = SecretContext {
            plane: "application".into(),
            realm_id: Some("realm-one".into()),
            purpose: "provider_client_secret".into(),
            record_id: "secret-one".into(),
            version: 1,
        };
        let envelope = store()
            .seal(&context, b"synthetic-google-secret")
            .await
            .unwrap();
        assert_ne!(envelope.ciphertext, b"synthetic-google-secret");
        assert_eq!(
            &*store().open(&context, &envelope).await.unwrap(),
            b"synthetic-google-secret"
        );
        context.realm_id = Some("realm-two".into());
        assert!(store().open(&context, &envelope).await.is_err());
        context.realm_id = Some("realm-one".into());
        let wrong = EnvelopeStore {
            transport: Arc::new(LocalWrapping(crate::config::SecretKey::for_tests(32))),
            keys: vec![LOCAL_WRAPPING_KEY.into()],
        };
        assert!(wrong.open(&context, &envelope).await.is_err());
        let mut tampered = envelope;
        tampered.ciphertext[0] ^= 1;
        assert!(store().open(&context, &tampered).await.is_err());
    }
}
