//! Signing-key administration and public JWKS projections.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{
        ApiError, ExpectedRevision, PageQuery, SafeJson, SafePath as Path, SafeQuery as Query,
    },
};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use customer_identity_application::signing::{SigningKey as DomainKey, SigningKeys};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Jwk contract contains no protected key material.
#[derive(Serialize, ToSchema)]
pub struct Jwk {
    /// Immutable key identity.
    pub kid: Uuid,
    /// EC public key type.
    pub kty: &'static str,
    /// P-256 curve.
    pub crv: &'static str,
    /// ES256 signing algorithm.
    pub alg: &'static str,
    /// Base64url public x coordinate.
    pub x: String,
    /// Base64url public y coordinate.
    pub y: String,
}
/// Jwks contract contains no protected key material.
#[derive(Serialize, ToSchema)]
pub struct Jwks {
    /// Active and overlap public verification keys.
    pub keys: Vec<Jwk>,
}
/// SigningKey contract contains no protected key material.
#[derive(Serialize, ToSchema)]
pub struct SigningKey {
    /// Immutable key ID and JOSE kid.
    pub id: Uuid,
    /// Immutable directory owner.
    pub identity_directory_id: Uuid,
    /// ES256 only.
    pub algorithm: &'static str,
    /// Public material only.
    pub public_jwk: Jwk,
    /// Staged, active, verifying or retired.
    pub status: &'static str,
    /// Earliest permitted retirement time in Unix seconds.
    pub retain_until: Option<i64>,
    /// Optimistic revision.
    pub revision: u64,
}
/// StageSigningKey contract contains no protected key material.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StageSigningKey {
    /// Backend-specific immutable reference (OVH UUID or AWS key ARN).
    pub key_reference: Option<String>,
    /// Compatibility alias for existing AWS callers; cannot accompany key_reference.
    pub kms_key_arn: Option<String>,
}
/// SigningKeyPage contract contains no protected key material.
#[derive(Serialize, ToSchema)]
pub struct SigningKeyPage {
    /// Authorized public metadata page.
    pub items: Vec<SigningKey>,
    /// Next UUID cursor when more may exist.
    pub next_cursor: Option<String>,
}
/// Rejects malformed stored public points instead of exposing partial keys.
fn jwk(v: &DomainKey) -> Result<Jwk, ApiError> {
    if v.public_key.len() != 65 || v.public_key[0] != 4 {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_unavailable",
        ));
    }
    Ok(Jwk {
        kid: *v.id.as_uuid(),
        kty: "EC",
        crv: "P-256",
        alg: "ES256",
        x: URL_SAFE_NO_PAD.encode(&v.public_key[1..33]),
        y: URL_SAFE_NO_PAD.encode(&v.public_key[33..65]),
    })
}
/// Projects safe administrative metadata.
fn dto(v: DomainKey) -> Result<SigningKey, ApiError> {
    let public_jwk = jwk(&v)?;
    Ok(SigningKey {
        id: *v.id.as_uuid(),
        identity_directory_id: *v.directory.as_uuid(),
        algorithm: "ES256",
        public_jwk,
        status: v.status.as_str(),
        retain_until: v.retain_until,
        revision: v.revision,
    })
}
/// Missing custody is an explicit unavailable capability.
fn store(state: &BusinessState) -> Result<&crate::signing_store::PgSigningStore, ApiError> {
    state.signing.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "signing_unavailable",
    ))
}
/// stage with explicit custody and safe public projections.
#[utoipa::path(post,operation_id="signing_stage",path="/v1/admin/identity-directories/{identity_directory_id}/signing-keys",params(("identity_directory_id"=Uuid,Path)),request_body=StageSigningKey,responses((status=200,description="Operation completed",body=SigningKey),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn stage(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<StageSigningKey>,
) -> Result<Response, ApiError> {
    if input.key_reference.is_some() && input.kms_key_arn.is_some() {
        return Err(
            customer_identity_application::administration::AdministrationError::Invalid.into(),
        );
    }
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(store(&state)?
        .stage_key(actor, dir, input.key_reference.or(input.kms_key_arn))
        .await?)?))
}
/// read with explicit custody and safe public projections.
#[utoipa::path(get,operation_id="signing_read",path="/v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}",params(("identity_directory_id"=Uuid,Path),("key_id"=Uuid,Path)),responses((status=200,description="Operation completed",body=SigningKey),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(store(&state)?
        .read_key(actor, dir, IdentityId::from_uuid(id))
        .await?)?))
}
/// list with explicit custody and safe public projections.
#[utoipa::path(get,operation_id="signing_list",path="/v1/admin/identity-directories/{identity_directory_id}/signing-keys",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=SigningKeyPage),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    let (limit, cursor) = input.validate()?;
    let after = cursor
        .map(|v| Uuid::parse_str(&v).map(IdentityId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    let items = store(&state)?
        .list_keys(actor, dir, after, limit)
        .await?
        .into_iter()
        .map(dto)
        .collect::<Result<Vec<_>, _>>()?;
    let next_cursor = if items.len() == limit as usize {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    Ok(no_store(SigningKeyPage { items, next_cursor }))
}
/// activate with explicit custody and safe public projections.
#[utoipa::path(post,operation_id="signing_activate",path="/v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}/activate",params(("identity_directory_id"=Uuid,Path),("key_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=SigningKey),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn activate(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(store(&state)?
        .activate_key(actor, dir, IdentityId::from_uuid(id), input.validate()?)
        .await?)?))
}
/// retire with explicit custody and safe public projections.
#[utoipa::path(post,operation_id="signing_retire",path="/v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}/retire",params(("identity_directory_id"=Uuid,Path),("key_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Operation completed",body=SigningKey),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn retire(
    State(state): State<Arc<BusinessState>>,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let dir = IdentityDirectoryId::from_uuid(directory);
    Ok(no_store(dto(store(&state)?
        .retire_key(actor, dir, IdentityId::from_uuid(id), input.validate()?)
        .await?)?))
}
/// public jwks with explicit custody and safe public projections.
#[utoipa::path(get,operation_id="signing_public_jwks",path="/directories/{identity_directory_id}/jwks",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Operation completed",body=Jwks),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Insufficient permission",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or lifecycle conflict",body=crate::transport::ErrorBody),(status=413,description="Request too large",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn public_jwks(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
) -> Result<Response, ApiError> {
    let dir = IdentityDirectoryId::from_uuid(directory);
    let keys = store(&state)?
        .public_keys(dir)
        .await?
        .iter()
        .map(jwk)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(no_store(Jwks { keys }))
}
/// Composes key administration and public verification routes.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/signing-keys",
            get(list).post(stage),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}",
            get(read),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}/activate",
            post(activate),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}/retire",
            post(retire),
        )
        .route(
            "/directories/{identity_directory_id}/jwks",
            get(public_jwks),
        )
}
