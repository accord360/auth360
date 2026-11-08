//! Provider credentials are delivered only to the consented confidential backend.
use crate::{
    business_http::{BusinessState, no_store},
    transport::{ApiError, SafeJson, SafePath as Path},
};
use axum::{
    Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::post,
};
use customer_identity_application::protocol::{InspectToken, ProtocolError};
use identity_core_adapters::vault_envelope::{ConnectionSecretKind, VaultEnvelope};
use identity_core_application::{
    session::token::SessionToken,
    vault::{ProviderVaultContext, RefreshStatus, VaultContext, refresh_connection},
};
use identity_core_domain::{
    delegation::{ConnectionId, DelegationContext},
    identity::{IdentityDirectoryId, IdentityId, IdentityRef, IdentityScope},
    provider_scope::ProviderScopes,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

/// Customer-subject broker token; client credentials use HTTP Basic authentication.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderTokenRequest {
    /// Auth360 access token issued for this backend's provider authorization.
    #[schema(write_only=true,format=Password)]
    pub subject_token: String,
}
/// One-time server response. Never log, hydrate, trace or send this object to a model.
#[derive(Serialize, ToSchema)]
pub struct ProviderTokenResponse {
    /// Provider access credential, never an Auth360 replacement or refresh credential.
    pub access_token: String,
    /// Upstream token authentication scheme.
    pub token_type: &'static str,
    /// Actual upstream permissions; this metadata does not narrow the credential.
    pub scope: String,
    /// Actual remaining upstream lifetime, which may outlast local authorization.
    pub expires_in: u32,
    /// Remaining local permission to obtain credentials, not upstream token expiry.
    pub authorization_expires_in: u32,
}
#[derive(sqlx::FromRow)]
struct Authorization {
    user_id: Uuid,
    connection_id: Uuid,
    connector_id: Uuid,
    connection_generation: i64,
    approved_scopes: Vec<String>,
    allowed_scopes: Vec<String>,
    expires_at_seconds: i64,
}
fn error(e: ProtocolError) -> ApiError {
    match e {
        ProtocolError::Unavailable => {
            ApiError(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        ProtocolError::InvalidClient => ApiError(StatusCode::UNAUTHORIZED, "invalid_client"),
        _ => ApiError(StatusCode::FORBIDDEN, "provider_authorization_denied"),
    }
}
#[allow(clippy::too_many_arguments)]
async fn authorization(
    state: &BusinessState,
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: Uuid,
    client: IdentityId,
    secret: &SessionToken,
    token: &str,
    headers: &HeaderMap,
    consume: bool,
) -> Result<Authorization, ApiError> {
    let signing = state.signing.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "signing_unavailable",
    ))?;
    crate::token_inspection::authenticate(
        signing,
        tx,
        &InspectToken {
            directory,
            client,
            secret: Some(secret),
            token,
        },
        false,
    )
    .await
    .map_err(error)?;
    let access = crate::token_inspection::validate_access(
        tx,
        &crate::token_inspection::AccessSelection {
            directory,
            client,
            token,
        },
    )
    .await
    .map_err(error)?
    .ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid_subject_token"))?;
    let user = access.user.ok_or(ApiError(
        StatusCode::FORBIDDEN,
        "customer_authorization_required",
    ))?;
    if access.session.is_none()
        || !access.metadata.audiences.contains(&format!(
            "{}/provider-authorizations",
            access.metadata.issuer
        ))
        || crate::provider_broker::grant_authorization(tx, directory, access.grant)
            .await
            .map_err(error)?
            != Some(id)
    {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "provider_authorization_not_found",
        ));
    }
    if headers.get_all("dpop").iter().count() > 1 {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_dpop_proof"));
    }
    match access.metadata.proof_thumbprint {
        Some(expected) => {
            let raw = headers
                .get("dpop")
                .and_then(|v| v.to_str().ok())
                .ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid_dpop_proof"))?;
            let endpoint = format!(
                "{}/v1/identity-directories/{}/provider-authorizations/{id}/access-token",
                state.public_origin,
                directory.as_uuid()
            );
            let proof = crate::dpop::verify(
                raw,
                "POST",
                &endpoint,
                Some(token),
                jiff::Timestamp::now().as_second(),
            )
            .map_err(error)?;
            if proof.thumbprint != expected {
                return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_dpop_proof"));
            }
            if consume {
                crate::protocol_store::consume_proof(tx, *directory.as_uuid(), &proof)
                    .await
                    .map_err(error)?;
            }
        }
        None if headers.contains_key("dpop") => {
            return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_dpop_proof"));
        }
        None => {}
    }
    sqlx::query_as("SELECT g.user_id,g.connection_id,g.connector_id,g.connection_generation,g.approved_scopes,b.allowed_scopes,g.expires_at_seconds FROM customer_provider_authorizations g JOIN customer_provider_bindings b ON (b.identity_directory_id,b.client_id,b.connector_id)=(g.identity_directory_id,g.client_id,g.connector_id) WHERE g.identity_directory_id=$1 AND g.id=$2 AND g.user_id=$3 AND g.client_id=$4 AND NOT g.revoked FOR UPDATE OF g")
        .bind(directory.as_uuid()).bind(id).bind(user).bind(client.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|error(ProtocolError::Unavailable))?
        .ok_or(ApiError(StatusCode::NOT_FOUND,"provider_authorization_not_found"))
}

/// Delivers a current provider access token only to its customer-authorized confidential backend.
#[utoipa::path(post,operation_id="provider_authorization_access_token",path="/v1/identity-directories/{identity_directory_id}/provider-authorizations/{authorization_id}/access-token",params(("identity_directory_id"=Uuid,Path),("authorization_id"=Uuid,Path)),request_body=ProviderTokenRequest,responses((status=200,description="Confidential backend-only provider credential",body=ProviderTokenResponse),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Invalid client or subject token",body=crate::transport::ErrorBody),(status=403,description="Provider authority denied",body=crate::transport::ErrorBody),(status=404,description="Owned authorization not found",body=crate::transport::ErrorBody),(status=409,description="Reconnect or consent required",body=crate::transport::ErrorBody),(status=429,description="Retry later",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)))]
pub(crate) async fn access_token(
    State(state): State<Arc<BusinessState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<ProviderTokenRequest>,
) -> Result<Response, ApiError> {
    if input.subject_token.len() > 16384 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let (client, secret) = crate::protocol_http::basic(&headers).map_err(error)?;
    crate::enrollment_http::limit(
        &state,
        directory,
        peer,
        &headers,
        &format!("provider-broker:{}", client.as_uuid()),
    )
    .await?;
    let d = IdentityDirectoryId::from_uuid(directory);
    let custody = state.vault_custody.as_deref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "vault_unavailable",
    ))?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| error(ProtocolError::Unavailable))?;
    let initial = authorization(
        &state,
        &mut tx,
        d,
        id,
        client,
        &secret,
        &input.subject_token,
        &headers,
        true,
    )
    .await?;
    let context = VaultContext {
        owner: DelegationContext {
            product: crate::vault_store::PRODUCT,
            deployment: state.deployment_id,
            owner: IdentityRef::new(
                IdentityId::from_uuid(initial.user_id),
                IdentityScope::Application { directory_id: d },
            ),
        },
        connection: ConnectionId::from_uuid(initial.connection_id),
        generation: initial.connection_generation as u64,
    };
    tx.commit()
        .await
        .map_err(|_| error(ProtocolError::Unavailable))?;
    let vault = crate::vault_store::PgVaultStore::new(
        state.store.clone(),
        crate::vault_store::BorrowedEnvelope(custody),
        crate::vault_store::PRODUCT,
        state.deployment_id,
    );
    let provider =
        crate::connector_store::provider(&state.store.pool, directory, initial.connector_id)
            .await?;
    match refresh_connection(&vault, &provider, context)
        .await
        .map_err(|_| error(ProtocolError::Unavailable))?
    {
        RefreshStatus::Ready => {}
        RefreshStatus::Busy | RefreshStatus::RateLimited | RefreshStatus::RetryLater => {
            return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "retry_later"));
        }
        _ => {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "provider_reconnect_required",
            ));
        }
    }
    // Serialize the final grant check, credential read and release audit with revocation.
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| error(ProtocolError::Unavailable))?;
    let current = authorization(
        &state,
        &mut tx,
        d,
        id,
        client,
        &secret,
        &input.subject_token,
        &headers,
        false,
    )
    .await?;
    if current.connection_id != initial.connection_id
        || current.connection_generation != initial.connection_generation
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "provider_authorization_changed",
        ));
    }
    let (cipher,actual,expiry):(Vec<u8>,Vec<String>,i64)=sqlx::query_as("SELECT v.access_ciphertext,c.granted_scopes,v.expires_at_seconds FROM customer_connection_credentials v JOIN customer_connections c ON (c.identity_directory_id,c.id,c.user_id)=(v.identity_directory_id,v.connection_id,v.user_id) WHERE v.identity_directory_id=$1 AND v.connection_id=$2 AND v.user_id=$3 AND v.generation=$4 AND c.consent_generation=$4 AND c.status='ready' AND v.state='ready' AND v.expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))+15 FOR UPDATE OF v,c")
        .bind(directory).bind(current.connection_id).bind(current.user_id).bind(current.connection_generation).fetch_optional(&mut *tx).await.map_err(|_|error(ProtocolError::Unavailable))?.ok_or(ApiError(StatusCode::CONFLICT,"provider_reconnect_required"))?;
    let approved = ProviderScopes::new(current.approved_scopes.clone())
        .map_err(|_| error(ProtocolError::Unavailable))?;
    let allowed = ProviderScopes::new(current.allowed_scopes)
        .map_err(|_| error(ProtocolError::Unavailable))?;
    let actual = ProviderScopes::new(actual).map_err(|_| error(ProtocolError::Unavailable))?;
    if !approved.permits_delivery(&allowed, &approved, &actual) {
        return Err(ApiError(StatusCode::CONFLICT, "provider_consent_required"));
    }
    let bytes = VaultEnvelope::new(crate::vault_store::BorrowedEnvelope(custody))
        .open(context, ConnectionSecretKind::Access, &cipher)
        .await
        .map_err(|_| error(ProtocolError::Unavailable))?;
    // Authenticate the retained connection context before resealing; never reinterpret old ciphertext.
    let delivery_context = ProviderVaultContext {
        connection: context,
        client,
        authorization: IdentityId::from_uuid(id),
    };
    let envelope = VaultEnvelope::new(crate::vault_store::BorrowedEnvelope(custody));
    let sealed = envelope
        .seal_for_provider(delivery_context, &bytes)
        .await
        .map_err(|_| error(ProtocolError::Unavailable))?;
    let stored:Vec<u8>=sqlx::query_scalar("UPDATE customer_provider_authorizations SET delivery_ciphertext=$3 WHERE identity_directory_id=$1 AND id=$2 AND NOT revoked RETURNING delivery_ciphertext")
        .bind(directory).bind(id).bind(sealed).fetch_one(&mut *tx).await.map_err(|_|error(ProtocolError::Unavailable))?;
    let bytes = envelope
        .open_for_provider(delivery_context, &stored)
        .await
        .map_err(|_| error(ProtocolError::Unavailable))?;
    let now = jiff::Timestamp::now().as_second();
    let token = String::from_utf8(bytes).map_err(|_| error(ProtocolError::Unavailable))?;
    if current.expires_at_seconds <= now {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "provider_authorization_expired",
        ));
    }
    sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'provider_authorization.credential_delivered',$5)")
        .bind(directory).bind(Uuid::new_v4()).bind(client.as_uuid()).bind(current.user_id).bind(id).execute(&mut *tx).await.map_err(|_|error(ProtocolError::Unavailable))?;
    tx.commit()
        .await
        .map_err(|_| error(ProtocolError::Unavailable))?;
    Ok(no_store(ProviderTokenResponse {
        access_token: token,
        token_type: "Bearer",
        scope: actual.values().join(" "),
        expires_in: u32::try_from(expiry - now).map_err(|_| error(ProtocolError::Unavailable))?,
        authorization_expires_in: u32::try_from(current.expires_at_seconds - now)
            .map_err(|_| error(ProtocolError::Unavailable))?,
    }))
}

pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route("/v1/identity-directories/{identity_directory_id}/provider-authorizations/{authorization_id}/access-token",post(access_token))
}
