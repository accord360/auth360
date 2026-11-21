//! Bounded transport primitives and non-disclosing errors for business handlers.
use axum::{
    Json,
    extract::{FromRequest, Request, rejection::JsonRejection},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use customer_identity_application::administration::AdministrationError;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::net::IpAddr;
use utoipa::ToSchema;

/// Stable public error body; never carries internal source errors or supplied values.
#[derive(Serialize, ToSchema)]
pub struct ErrorBody {
    /// Allowlisted machine-readable error category.
    pub error: &'static str,
}
/// Typed public response error with fixed diagnostics.
#[derive(Debug, Clone, Copy)]
pub struct ApiError(
    /// Fixed HTTP status.
    pub StatusCode,
    /// Fixed allowlisted error code.
    pub &'static str,
);
/// Errors are never cached, including authentication failures.
impl IntoResponse for ApiError {
    /// Serializes only the allowlisted code, not the underlying dependency error.
    fn into_response(self) -> Response {
        (
            self.0,
            [(header::CACHE_CONTROL, "no-store")],
            Json(ErrorBody { error: self.1 }),
        )
            .into_response()
    }
}
/// Maps application decisions without exposing resource existence or SQL details.
impl From<AdministrationError> for ApiError {
    /// All domain failures have fixed non-secret transport representations.
    fn from(value: AdministrationError) -> Self {
        match value {
            AdministrationError::Invalid => Self(StatusCode::BAD_REQUEST, "invalid_request"),
            AdministrationError::Unauthenticated => {
                Self(StatusCode::UNAUTHORIZED, "unauthenticated")
            }
            AdministrationError::Forbidden => Self(StatusCode::FORBIDDEN, "forbidden"),
            AdministrationError::NotFound => Self(StatusCode::NOT_FOUND, "not_found"),
            AdministrationError::Conflict => Self(StatusCode::CONFLICT, "revision_conflict"),
            AdministrationError::Unavailable => {
                Self(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
            }
        }
    }
}
/// JSON extractor that hides serde field/value diagnostics from clients.
pub struct SafeJson<T>(
    /// Deserialized bounded request DTO.
    pub T,
);
/// Uses Axum body limits while replacing all detailed rejection text.
impl<S, T> FromRequest<S> for SafeJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;
    /// Extracts bounded JSON; DTOs must separately deny unknown fields.
    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(request, state)
            .await
            .map(|Json(value)| Self(value))
            .map_err(|error: JsonRejection| {
                if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    ApiError(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large")
                } else {
                    ApiError(StatusCode::BAD_REQUEST, "invalid_request")
                }
            })
    }
}
/// Shared page controls; cursors are validated by each typed ownership boundary.
#[derive(Debug, Deserialize, ToSchema, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct PageQuery {
    /// Requested maximum results (1–100), default 50.
    #[param(minimum = 1, maximum = 100, default = 50)]
    pub limit: Option<u16>,
    /// Opaque keyset cursor, never SQL or an arbitrary offset.
    #[param(max_length = 512)]
    pub cursor: Option<String>,
}
/// Rejects unbounded limits and cursor input before persistence.
impl PageQuery {
    /// Returns a bounded limit and bounded raw cursor for typed decoding.
    pub fn validate(self) -> Result<(u16, Option<String>), ApiError> {
        let limit = self.limit.unwrap_or(50);
        if !(1..=100).contains(&limit)
            || self
                .cursor
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 512)
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"));
        }
        Ok((limit, self.cursor))
    }
}
/// Revision-bearing mutation DTO; entity-specific updates use the same bound.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExpectedRevision {
    /// Revision last observed by the caller.
    pub expected_revision: u64,
}
/// Rejects revisions PostgreSQL cannot represent before executing a mutation.
impl ExpectedRevision {
    /// Returns a positive signed-storage-compatible revision.
    pub fn validate(self) -> Result<u64, ApiError> {
        if self.expected_revision == 0 || self.expected_revision > i64::MAX as u64 {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_revision"));
        }
        Ok(self.expected_revision)
    }
}
/// Resolves a source only through explicitly trusted reverse proxy addresses.
/// Untrusted socket peers cannot influence the result with forwarding headers.
pub fn trusted_source(
    peer: IpAddr,
    forwarded: Option<&str>,
    trusted: &[IpAddr],
) -> Result<IpAddr, ApiError> {
    if !trusted.contains(&peer) {
        return Ok(peer);
    }
    let Some(forwarded) = forwarded else {
        return Ok(peer);
    };
    if forwarded.len() > 1024 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_forwarding"));
    }
    let chain: Vec<IpAddr> = forwarded
        .split(',')
        .map(|s| s.trim().parse())
        .collect::<Result<_, _>>()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_forwarding"))?;
    if chain.is_empty() || chain.len() > 16 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_forwarding"));
    }
    let mut source = peer;
    for address in chain.into_iter().rev() {
        if !trusted.contains(&source) {
            break;
        }
        source = address;
    }
    Ok(source)
}
/// Browser cookie mutations require an exact configured origin and CSRF validation.
/// This origin check is one gate, not a substitute for session-bound CSRF tokens.
pub fn require_origin(origin: Option<&str>, allowed: &[String]) -> Result<(), ApiError> {
    match origin {
        Some(value) if allowed.iter().any(|allowed| allowed == value) => Ok(()),
        _ => Err(ApiError(StatusCode::FORBIDDEN, "invalid_origin")),
    }
}

/// Path extractor with fixed rejection text instead of reflecting submitted values.
pub struct SafePath<T>(
    /// Deserialized typed path parameters.
    pub T,
);
/// Path ownership still must be checked by the application operation.
impl<S, T> axum::extract::FromRequestParts<S> for SafePath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;
    /// Rejects invalid IDs without including the untrusted path in the response.
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        axum::extract::Path::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Path(value)| Self(value))
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_path"))
    }
}
/// Query extractor with bounded request URI and non-reflective parsing failures.
pub struct SafeQuery<T>(
    /// Deserialized query DTO, subsequently subject to product bounds.
    pub T,
);
/// Queries never become raw SQL fragments or unbounded offsets.
impl<S, T> axum::extract::FromRequestParts<S> for SafeQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;
    /// Rejects oversized and malformed queries without serde diagnostics.
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        if parts.uri.query().is_some_and(|value| value.len() > 2048) {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_query"));
        }
        axum::extract::Query::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Query(value)| Self(value))
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_query"))
    }
}

/// Fixed successful mutation result without secrets or internal diagnostics.
#[derive(serde::Serialize, ToSchema)]
pub struct Completed {
    /// Always completed after the transaction acknowledges success.
    pub status: &'static str,
}

/// Builds closed string choices for schema-driven clients without changing runtime parsing.
fn choices(values: &[&str]) -> utoipa::openapi::schema::Object {
    utoipa::openapi::schema::ObjectBuilder::new()
        .schema_type(utoipa::openapi::schema::Type::String)
        .enum_values(Some(values.iter().copied()))
        .build()
}
/// Enrollment gates accepted by directory policy parsing.
pub(crate) fn signup_policy_schema() -> utoipa::openapi::schema::Object {
    choices(&["open", "invite_only", "closed"])
}
/// Supported upstream identity provider kinds.
pub(crate) fn provider_kind_schema() -> utoipa::openapi::schema::Object {
    choices(&["google", "microsoft", "oidc"])
}
/// Editable membership roles; ownership uses its separate transfer operation.
pub(crate) fn member_role_schema() -> utoipa::openapi::schema::Object {
    choices(&["admin", "member"])
}
/// Intrinsic identity scopes, distinct from arbitrary resource scope IDs.
pub(crate) fn oidc_scopes_schema() -> utoipa::openapi::schema::Array {
    utoipa::openapi::schema::ArrayBuilder::new()
        .items(choices(&["openid", "profile", "email"]))
        .build()
}
/// Reuses the exact permission vocabulary enforced by administrator persistence.
pub(crate) fn permissions_schema() -> utoipa::openapi::schema::Array {
    utoipa::openapi::schema::ArrayBuilder::new()
        .items(choices(crate::administrator_store::PERMISSIONS))
        .build()
}
