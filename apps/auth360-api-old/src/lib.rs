mod auth_mechanics;
mod bootstrap;
mod client_access;
mod communication;
pub mod config;
mod console_operations;
mod context;
pub mod contracts;
pub mod custody_config;
#[cfg(test)]
mod cutover_parity_tests;
mod directory;
mod discovery;
mod domain;
mod error;
mod federation;
mod kms;
pub mod lifecycle;
mod management_authorization;
mod management_identity;
#[cfg(test)]
mod management_plane_tests;
#[cfg(test)]
mod migration_tests;
mod oauth;
pub mod openapi;
mod password;
mod plane_audit;
mod realm_authentication;
mod realm_groups;
mod realm_identity;
mod realm_oauth_admin;
#[cfg(test)]
mod realm_plane_tests;
mod realm_roles;
mod scope_authority;
mod secret_custody;
mod signing;
mod tenant_directory;
mod tenant_groups;
mod tenant_onboarding;
mod tenant_realms;
mod tenant_resource_sets;
mod tenant_roles;

use std::{iter, sync::Arc};

use crate::contracts::errors::ApiError;
use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use config::{DeploymentMode, SecurityConfig};
use domain::{Clock, RandomSource, RingRandomSource, SystemClock};
use error::KernelError;
use signing::{KeyBackend, LocalDevelopmentKeyBackend};
use sqlx::PgPool;
use tower_http::{sensitive_headers::SetSensitiveRequestHeadersLayer, trace::TraceLayer};

/// Runs one-time administrator provisioning after migrations complete and before the API listens.
pub async fn initialize_bootstrap(
    db: &PgPool,
    security: &SecurityConfig,
) -> Result<(), KernelError> {
    normalize_realm_issuers(db, security).await?;
    bootstrap::ensure(db, security).await.map(|_| ())
}

/// Reconcile the stored Realm issuers before the process begins serving OAuth traffic. This keeps
/// discovery documents and signed token claims on the configured public protocol origin after a
/// deployment moves from a direct API address to a reverse proxy (or the reverse).
async fn normalize_realm_issuers(
    db: &PgPool,
    security: &SecurityConfig,
) -> Result<(), KernelError> {
    let mut transaction = db.begin().await?;
    let realms: Vec<(String, String)> = sqlx::query_as("SELECT id, slug FROM realms FOR UPDATE")
        .fetch_all(&mut *transaction)
        .await?;
    for (realm_id, slug) in realms {
        let issuer = security.realm_issuer(&slug);
        sqlx::query(
            "UPDATE realms
             SET issuer=$2, config_revision=config_revision+1, updated_at=NOW()
             WHERE id=$1 AND issuer IS DISTINCT FROM $2",
        )
        .bind(realm_id)
        .bind(issuer)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}

#[derive(Clone)]
pub struct AppState {
    db: PgPool,
    security: Arc<SecurityConfig>,
    key_backend: Option<Arc<dyn KeyBackend>>,
    custody: Option<Arc<secret_custody::EnvelopeStore>>,
    federation_http: Arc<dyn federation::protocol::Transport>,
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
            custody: None,
            federation_http: Arc::new(federation::protocol::PublicHttp),
            clock: Arc::new(SystemClock),
            random: Arc::new(RingRandomSource),
            communication,
            user_auth_argon2,
            account_dummy_password_hash,
            realm_dummy_password_hash,
        }
    }

    pub async fn initialize_custody(&mut self) -> Result<(), crate::error::KernelError> {
        if let Some(config) = &self.security.custody {
            let transport = kms::AwsKms::connect(&config.region).await?;
            self.key_backend = Some(Arc::new(signing::KmsKeyBackend {
                transport: transport.clone(),
                keys: config.signing_keys.clone(),
            }));
            self.custody = Some(Arc::new(secret_custody::EnvelopeStore {
                transport,
                keys: config.wrapping_keys.clone(),
            }));
            tokio::time::timeout(std::time::Duration::from_secs(30), self.custody_ready())
                .await
                .map_err(|_| kms::unavailable())??;
        } else if let Some(key) = &self.security.development_key_encryption_key {
            self.custody = Some(Arc::new(secret_custody::EnvelopeStore {
                transport: Arc::new(secret_custody::LocalWrapping(key.clone())),
                keys: vec![secret_custody::LOCAL_WRAPPING_KEY.into()],
            }));
        }
        Ok(())
    }
    async fn custody_ready(&self) -> Result<(), crate::error::KernelError> {
        if let Some(config) = &self.security.custody {
            let store = self.custody.as_ref().ok_or_else(kms::unavailable)?;
            for key in &config.signing_keys {
                signing::public_jwk_from_spki(
                    &store.transport.public_key(key).await?,
                    "readiness",
                )?;
            }
            for key in &config.wrapping_keys {
                store.transport.wrapping_ready(key).await?;
            }
        }
        Ok(())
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
    identity_router(state)
}

/// Composes the managed or standalone route surface for the caller's deployment mode. The
/// Account/Workspace compatibility plane this once ran alongside was removed at cutover (12.7):
/// this is the only router, not a "next generation" one.
fn identity_router(state: AppState) -> Router {
    let public = Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .merge(management_identity::public_router())
        .merge(federation::api::router())
        .merge(federation::account::router())
        .merge(realm_identity::public_router())
        .merge(realm_authentication::public_router())
        .merge(oauth::public_router())
        .merge(discovery::router());
    let self_service = management_identity::self_service_router()
        .merge(console_operations::self_service_router())
        .merge(federation::providers::management_router())
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            management_identity::require_management,
        ));
    let realm_core = match state.security.deployment_mode {
        DeploymentMode::Managed => realm_identity::router()
            .merge(console_operations::router())
            .merge(realm_groups::router())
            .merge(realm_roles::router())
            .merge(client_access::router())
            .merge(realm_oauth_admin::router())
            .merge(secret_custody::router())
            .merge(federation::providers::router())
            .merge(tenant_onboarding::router())
            .merge(tenant_directory::router())
            .merge(tenant_groups::router())
            .merge(tenant_realms::router())
            .merge(tenant_resource_sets::router())
            .merge(tenant_roles::router())
            .merge(management_authorization::router()),
        DeploymentMode::Standalone => realm_identity::standalone_router()
            .merge(console_operations::standalone_router())
            .merge(realm_groups::standalone_router())
            .merge(realm_roles::standalone_router())
            .merge(client_access::standalone_router())
            .merge(realm_oauth_admin::standalone_router())
            .merge(secret_custody::standalone_router())
            .merge(federation::providers::standalone_router()),
    }
    .route_layer(middleware::from_fn_with_state(
        state.clone(),
        management_identity::require_management,
    ));

    public
        .merge(self_service)
        .merge(realm_core)
        .with_state(state)
        .layer(TraceLayer::new_for_http())
        .layer(SetSensitiveRequestHeadersLayer::new(iter::once(
            header::AUTHORIZATION,
        )))
}

#[utoipa::path(get, path = "/health", responses((status = 200, description = "Database reachable", body = String, content_type = "text/plain"), (status = 500, description = "Database unavailable")))]
async fn health(State(state): State<AppState>) -> Result<&'static str, LegacyError> {
    sqlx::query("SELECT 1").execute(&state.db).await?;
    Ok("ok")
}

#[utoipa::path(get, path = "/ready", responses((status = 200, description = "Deployment ready", body = String, content_type = "text/plain"), (status = 503, description = "Deployment prerequisites unavailable", body = String, content_type = "text/plain")))]
async fn ready(State(state): State<AppState>) -> Response {
    if sqlx::query("SELECT 1").execute(&state.db).await.is_err() {
        return (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response();
    }
    let cutover_complete = sqlx::query_scalar::<_, bool>(
        "SELECT phase IN ('cutover', 'cleaned')
         FROM identity_plane_migration_gate WHERE singleton=TRUE",
    )
    .fetch_optional(&state.db)
    .await;
    if !matches!(cutover_complete, Ok(Some(true))) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "identity-plane cutover is not ready",
        )
            .into_response();
    }

    let bootstrap_complete: Result<bool, sqlx::Error> = sqlx::query_scalar(
        "SELECT state='completed' AND deployment_mode=$1
         FROM bootstrap_state WHERE singleton=TRUE",
    )
    .bind(state.security.deployment_mode.as_str())
    .fetch_optional(&state.db)
    .await
    .map(|state| state.unwrap_or(false));
    if !matches!(bootstrap_complete, Ok(true)) {
        return (StatusCode::SERVICE_UNAVAILABLE, "bootstrap is not ready").into_response();
    }

    if !matches!(
        tokio::time::timeout(std::time::Duration::from_secs(6), state.custody_ready()).await,
        Ok(Ok(()))
    ) {
        return (StatusCode::SERVICE_UNAVAILABLE, "key custody is not ready").into_response();
    }
    if state.security.deployment_mode == DeploymentMode::Standalone {
        let Some(slug) = state.security.standalone_realm_slug.as_deref() else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "standalone realm is not configured",
            )
                .into_response();
        };
        let configured_realm: Result<Option<String>, sqlx::Error> = sqlx::query_scalar(
            "SELECT id
             FROM realms
             WHERE status='active' AND slug=$1 AND BTRIM(issuer)<>''
               AND (SELECT count(*) FROM realms WHERE status='active')=1",
        )
        .bind(slug)
        .fetch_optional(&state.db)
        .await;
        let Ok(Some(realm_id)) = configured_realm else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "standalone realm is not ready",
            )
                .into_response();
        };
        if !matches!(signing::usable_key_count(state.db(), &state, &realm_id).await,Ok(count) if count>0)
            || !matches!(
                discovery::protocol_issuance_ready(state.db(), &realm_id).await,
                Ok(true)
            )
        {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "standalone protocol is not ready",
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

#[cfg(test)]
mod router_tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use sqlx::PgPool;
    use tower::ServiceExt;

    use super::{AppState, identity_router, normalize_realm_issuers};
    use crate::config::{DeploymentMode, SecurityConfig};

    #[sqlx::test(migrations = "./migrations")]
    async fn startup_reconciles_existing_realm_issuers_to_the_public_protocol_origin(pool: PgPool) {
        sqlx::query(
            "INSERT INTO realms(id, slug, name, issuer, security_config)
             VALUES('rlm_finsnap', 'finsnap-dev', 'Finsnap Dev',
                    'http://localhost:3000/realms/finsnap-dev', '{}'::jsonb)",
        )
        .execute(&pool)
        .await
        .unwrap();

        normalize_realm_issuers(&pool, &SecurityConfig::for_tests("test"))
            .await
            .unwrap();

        let issuer: String = sqlx::query_scalar("SELECT issuer FROM realms WHERE id='rlm_finsnap'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(issuer, "http://localhost:3001/realms/finsnap-dev");
    }

    #[tokio::test]
    async fn next_generation_router_keeps_tenant_routes_out_of_standalone() {
        let managed = identity_router(AppState::test_without_database());
        let managed_response = managed
            .oneshot(
                Request::post("/tenants/ten_example/realms/rlm_example/users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(managed_response.status(), StatusCode::UNAUTHORIZED);

        let seed = AppState::test_without_database();
        let mut security = SecurityConfig::for_tests("test");
        security.deployment_mode = DeploymentMode::Standalone;
        security.standalone_realm_slug = Some("example".into());
        let standalone = identity_router(AppState::from_config(seed.db.clone(), security));
        let standalone_response = standalone
            .oneshot(
                Request::post("/tenants/ten_example/realms/rlm_example/users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(standalone_response.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn standalone_readiness_requires_bootstrap_one_realm_and_protocol_dependencies(
        pool: PgPool,
    ) {
        sqlx::query(
            "INSERT INTO realms(id, slug, name, issuer, security_config)
             VALUES('rlm_ready', 'ready', 'Ready Realm',
                    'https://idp.example.test/realms/ready', '{}'::jsonb)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut config = SecurityConfig::for_tests("test");
        config.deployment_mode = DeploymentMode::Standalone;
        config.standalone_realm_slug = Some("ready".into());
        let unavailable = identity_router(AppState::from_config(pool.clone(), config.clone()))
            .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);

        sqlx::query(
            "INSERT INTO users(id, display_name, status) VALUES('usr_ready', 'Ready', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE bootstrap_state
             SET state='completed', deployment_mode='standalone', bootstrap_user_id='usr_ready',
                 completed_at=NOW()
             WHERE singleton=TRUE",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO signing_keys(
                id, realm_id, kid, algorithm, status, public_jwk, encrypted_private_key,
                encryption_nonce, backend_ref, not_before
             ) VALUES(
                'key_ready', 'rlm_ready', 'ready-key', 'ES256', 'active',
                '{\"kty\":\"EC\",\"crv\":\"P-256\"}'::jsonb, E'\\\\x00',
                decode('000000000000000000000000', 'hex'), 'local-dev:test', NOW()
             )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO resource_servers(id, realm_id, name, audience,slug)
             VALUES('res_ready', 'rlm_ready', 'Ready API', 'https://api.example.test','api')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO scopes(id, realm_id, resource_server_id, name, description)
             VALUES('scp_ready', 'rlm_ready', 'res_ready', 'api:read', 'Read access')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oauth_clients(
                id, realm_id, name, application_type, client_type,
                token_endpoint_auth_method, grant_types, require_pkce
             ) VALUES(
                'cli_ready', 'rlm_ready', 'Ready machine', 'machine_to_machine', 'confidential',
                'client_secret_basic', ARRAY['client_credentials'], FALSE
             )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO client_credentials(id, realm_id, client_id, secret_verifier)
             VALUES(
                'crd_ready', 'rlm_ready', 'cli_ready',
                decode('0000000000000000000000000000000000000000000000000000000000000000', 'hex')
             )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO client_scope_mappings(id, realm_id, client_id, scope_id)
             VALUES('csm_ready', 'rlm_ready', 'cli_ready', 'scp_ready')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let ready = identity_router(AppState::from_config(pool.clone(), config.clone()))
            .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);

        sqlx::query(
            "INSERT INTO realms(id, slug, name, issuer, security_config)
             VALUES('rlm_other', 'other', 'Other Realm',
                    'https://idp.example.test/realms/other', '{}'::jsonb)",
        )
        .execute(&pool)
        .await
        .unwrap();

        let multiple_realms = identity_router(AppState::from_config(pool, config))
            .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(multiple_realms.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The mirror of the Tenant-route assertion above.  A managed deployment must not expose the
    /// standalone Realm surface either: `/realm/*` resolves authority from the one configured
    /// Realm, which is a claim a managed deployment cannot make.
    #[tokio::test]
    async fn next_generation_router_keeps_standalone_realm_routes_out_of_managed() {
        let seed = AppState::test_without_database();
        let mut security = SecurityConfig::for_tests("test");
        security.deployment_mode = DeploymentMode::Standalone;
        security.standalone_realm_slug = Some("example".into());
        let standalone = identity_router(AppState::from_config(seed.db.clone(), security));
        let standalone_response = standalone
            .oneshot(
                Request::post("/realm/rlm_example/users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(standalone_response.status(), StatusCode::UNAUTHORIZED);

        let managed = identity_router(AppState::test_without_database());
        let managed_response = managed
            .oneshot(
                Request::post("/realm/rlm_example/users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(managed_response.status(), StatusCode::NOT_FOUND);
    }

    /// Managed readiness carries no Realm requirement, so what it must prove instead is that the
    /// deployment was bootstrapped *in the mode it is now running*.  Restarting a managed
    /// deployment with standalone configuration (or the reverse) would otherwise resolve authority
    /// against a bootstrap that granted a different kind, so readiness fails closed while liveness
    /// stays available for the operator diagnosing it.
    #[sqlx::test(migrations = "./migrations")]
    async fn managed_readiness_requires_the_gate_and_a_mode_matching_bootstrap(pool: PgPool) {
        let config = SecurityConfig::for_tests("test");
        let ready = |pool: PgPool| async {
            identity_router(AppState::from_config(
                pool,
                SecurityConfig::for_tests("test"),
            ))
            .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
        };
        assert_eq!(config.deployment_mode, DeploymentMode::Managed);

        // The cutover migration leaves a migrated database at `cutover`, so walking the gate back
        // is what actually proves readiness consults it rather than passing incidentally.
        sqlx::query(
            "UPDATE identity_plane_migration_gate SET phase='backfilled' WHERE singleton=TRUE",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(ready(pool.clone()).await, StatusCode::SERVICE_UNAVAILABLE);

        sqlx::query(
            "UPDATE identity_plane_migration_gate SET phase='cutover' WHERE singleton=TRUE",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            ready(pool.clone()).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "the gate alone must not open readiness before bootstrap completes"
        );

        sqlx::query(
            "INSERT INTO users(id, display_name, status) VALUES('usr_managed', 'Managed', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE bootstrap_state
             SET state='completed', deployment_mode='standalone',
                 bootstrap_user_id='usr_managed', completed_at=NOW()
             WHERE singleton=TRUE",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            ready(pool.clone()).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "a restart in the other mode must not inherit the recorded bootstrap"
        );
        let liveness = identity_router(AppState::from_config(
            pool.clone(),
            SecurityConfig::for_tests("test"),
        ))
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
        assert_eq!(liveness.status(), StatusCode::OK);

        sqlx::query("UPDATE bootstrap_state SET deployment_mode='managed' WHERE singleton=TRUE")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(ready(pool).await, StatusCode::OK);
    }
}

mod realm_retirement;
