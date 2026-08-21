mod audit;
mod auth_mechanics;
mod client_access;
mod collections;
mod communication;
pub mod config;
mod context;
mod control;
mod discovery;
mod domain;
mod error;
mod groups;
mod management;
mod management_authorization;
mod management_identity;
#[cfg(test)]
mod management_plane_tests;
mod password;
mod realm_authentication;
mod realm_groups;
mod realm_identity;
#[cfg(test)]
mod realm_plane_tests;
mod realm_roles;
mod resource_sets;
mod signing;
mod tenant_directory;
mod tenant_groups;
mod tenant_onboarding;
mod tenant_realms;
mod tenant_resource_sets;
mod tenant_roles;
mod unified_identity;

use std::{iter, sync::Arc};

use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use config::SecurityConfig;
use domain::{Clock, RandomSource, RingRandomSource, SystemClock};
use error::KernelError;
use shared::ApiError;
use signing::{KeyBackend, LocalDevelopmentKeyBackend};
use sqlx::PgPool;
use tower_http::{sensitive_headers::SetSensitiveRequestHeadersLayer, trace::TraceLayer};

pub use control::verify_client_secret;

#[derive(Clone)]
pub struct AppState {
    db: PgPool,
    security: Arc<SecurityConfig>,
    key_backend: Option<Arc<dyn KeyBackend>>,
    clock: Arc<dyn Clock>,
    random: Arc<dyn RandomSource>,
    communication: Arc<dyn communication::CommunicationPort>,
    user_auth_argon2: Arc<tokio::sync::Semaphore>,
    account_dummy_password_hash: Option<Arc<str>>,
    /// The Realm plane's dummy hash, precomputed under the Realm pepper. Separate from the
    /// management one for the same reason the peppers are: verifying a miss must cost the same as
    /// a hit *in that plane*, and a hash made under the other pepper would never verify.
    realm_dummy_password_hash: Option<Arc<str>>,
}

impl AppState {
    pub fn new(db: PgPool) -> Self {
        Self::from_config(db, SecurityConfig::disabled())
    }

    pub fn from_config(db: PgPool, security: SecurityConfig) -> Self {
        let user_auth_argon2 = Arc::new(tokio::sync::Semaphore::new(
            security.user_auth_argon2_concurrency as usize,
        ));
        let key_backend = security
            .development_key_encryption_key
            .clone()
            .map(|key| Arc::new(LocalDevelopmentKeyBackend::new(key)) as Arc<dyn KeyBackend>);
        let communication = communication::from_mode(security.communication_mode);
        let account_dummy_password_hash = security
            .account_credential_pepper
            .as_ref()
            .and_then(|pepper| password::dummy_hash(pepper).ok())
            .map(Arc::from);
        let realm_dummy_password_hash = security
            .realm_credential_pepper
            .as_ref()
            .and_then(|pepper| password::dummy_hash(pepper).ok())
            .map(Arc::from);
        Self {
            db,
            security: Arc::new(security),
            key_backend,
            clock: Arc::new(SystemClock),
            random: Arc::new(RingRandomSource),
            communication,
            user_auth_argon2,
            account_dummy_password_hash,
            realm_dummy_password_hash,
        }
    }

    pub(crate) fn db(&self) -> &PgPool {
        &self.db
    }

    pub(crate) fn security(&self) -> &SecurityConfig {
        &self.security
    }

    pub(crate) fn key_backend(&self) -> Option<&Arc<dyn KeyBackend>> {
        self.key_backend.as_ref()
    }

    pub(crate) fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.clock.now()
    }

    pub(crate) fn fill_random(&self, destination: &mut [u8]) -> Result<(), KernelError> {
        self.random.fill(destination)
    }

    pub(crate) fn user_auth_argon2(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.user_auth_argon2
    }

    pub(crate) fn communication(&self) -> &Arc<dyn communication::CommunicationPort> {
        &self.communication
    }

    pub(crate) fn account_dummy_password_hash(&self) -> Option<&str> {
        self.account_dummy_password_hash.as_deref()
    }

    pub(crate) fn realm_dummy_password_hash(&self) -> Option<&str> {
        self.realm_dummy_password_hash.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn with_communication(
        mut self,
        communication: Arc<dyn communication::CommunicationPort>,
    ) -> Self {
        self.communication = communication;
        self
    }

    #[cfg(test)]
    pub(crate) fn test_without_database() -> Self {
        use sqlx::postgres::PgPoolOptions;

        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@localhost/auth360")
            .expect("test database URL is valid");
        Self::from_config(
            pool,
            SecurityConfig::for_tests("01234567890123456789012345678901"),
        )
    }
}

pub fn app(state: AppState) -> Router {
    let mut router = Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .merge(discovery::router());

    if state.security.unified_identity_enabled {
        router = router.merge(unified_identity::public_router());
    }

    if state.security.control_enabled && state.security.unified_identity_enabled {
        let management = control::router().merge(collections::router());
        let protected = management.route_layer(middleware::from_fn_with_state(
            state.clone(),
            management::require_management,
        ));
        let protected = protected.merge(
            unified_identity::management_router()
                .merge(groups::router())
                .merge(resource_sets::router())
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    unified_identity::require_account_management,
                )),
        );
        router = router.nest("/v1", protected);
    }

    router
        .with_state(state)
        .layer(TraceLayer::new_for_http())
        .layer(SetSensitiveRequestHeadersLayer::new(iter::once(
            header::AUTHORIZATION,
        )))
}

async fn health(State(state): State<AppState>) -> Result<&'static str, LegacyError> {
    sqlx::query("SELECT 1").execute(&state.db).await?;
    Ok("ok")
}

async fn ready(State(state): State<AppState>) -> Response {
    if sqlx::query("SELECT 1").execute(&state.db).await.is_err() {
        return (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response();
    }
    if state.security.unified_identity_enabled {
        let cutover_complete = sqlx::query_scalar::<_, bool>(
            "SELECT cleanup_completed AND phase='complete'
             FROM unified_identity_cutover_state WHERE singleton=TRUE",
        )
        .fetch_optional(&state.db)
        .await;
        if !matches!(cutover_complete, Ok(Some(true))) {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "unified identity cutover is not ready",
            )
                .into_response();
        }
    }
    (StatusCode::OK, "ready").into_response()
}

struct LegacyError {
    status: StatusCode,
    message: String,
}

impl From<sqlx::Error> for LegacyError {
    fn from(error: sqlx::Error) -> Self {
        tracing::error!(%error, "database request failed");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "internal server error".into(),
        }
    }
}

impl IntoResponse for LegacyError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiError {
                message: self.message,
            }),
        )
            .into_response()
    }
}
