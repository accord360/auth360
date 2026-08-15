mod audit;
mod collections;
mod communication;
pub mod config;
mod console_session;
mod control;
mod discovery;
mod domain;
mod error;
mod identity;
mod onboarding;
mod operator;
mod password;
mod protocol;
mod sharing;
mod signing;
mod unified_identity;
mod user_auth;

use std::{iter, sync::Arc};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, patch},
};
use config::SecurityConfig;
use domain::{Clock, RandomSource, RingRandomSource, SystemClock};
use error::KernelError;
use shared::{ApiError, CreateTodo, Todo};
use signing::{KeyBackend, LocalDevelopmentKeyBackend};
use sqlx::{FromRow, PgPool};
use tower_http::{sensitive_headers::SetSensitiveRequestHeadersLayer, trace::TraceLayer};
use uuid::Uuid;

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
        Self {
            db,
            security: Arc::new(security),
            key_backend,
            clock: Arc::new(SystemClock),
            random: Arc::new(RingRandomSource),
            communication,
            user_auth_argon2,
            account_dummy_password_hash,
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
        .route("/api/todos", get(list_todos).post(create_todo))
        .route("/api/todos/{id}/toggle", patch(toggle_todo))
        .route("/api/todos/{id}", delete(delete_todo))
        .merge(discovery::router())
        .merge(protocol::router());

    if state.security.user_authentication_enabled {
        router = router.merge(user_auth::public_router());
    }

    if state.security.customer_signup_enabled {
        router = router.merge(onboarding::router());
    }

    if state.security.unified_identity_enabled {
        router = router.merge(unified_identity::public_router());
    }

    if state.security.control_enabled {
        let management = control::router()
            .merge(collections::router())
            .merge(sharing::router())
            .merge(operator::management_router());
        let management = if state.security.principal_identity_enabled {
            management.merge(identity::router())
        } else {
            management
        };
        let management = if state.security.user_authentication_enabled {
            management.merge(user_auth::management_router())
        } else {
            management
        };
        let protected = if state.security.unified_identity_enabled
            || state.security.operator_access_enabled
            || state.security.legacy_bootstrap_enabled
        {
            management.route_layer(middleware::from_fn_with_state(
                state.clone(),
                operator::require_management,
            ))
        } else {
            management.route_layer(middleware::from_fn_with_state(
                state.clone(),
                control::require_admin,
            ))
        };
        let protected = if state.security.unified_identity_enabled {
            protected.merge(unified_identity::management_router().route_layer(
                middleware::from_fn_with_state(
                    state.clone(),
                    unified_identity::require_account_management,
                ),
            ))
        } else {
            protected
        };
        router = router.nest("/v1", protected);
        if state.security.operator_access_enabled {
            router = router.merge(operator::initialization_router());
            if state.security.console_session_vault_enabled {
                router = router.merge(console_session::router());
            }
        }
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

#[derive(FromRow)]
struct TodoRow {
    id: Uuid,
    title: String,
    completed: bool,
}

impl From<TodoRow> for Todo {
    fn from(row: TodoRow) -> Self {
        Self {
            id: row.id,
            title: row.title,
            completed: row.completed,
        }
    }
}

async fn list_todos(State(state): State<AppState>) -> Result<Json<Vec<Todo>>, LegacyError> {
    let rows = sqlx::query_as::<_, TodoRow>(
        "SELECT id, title, completed FROM todos ORDER BY created_at, id",
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(rows.into_iter().map(Todo::from).collect()))
}

async fn create_todo(
    State(state): State<AppState>,
    Json(input): Json<CreateTodo>,
) -> Result<(StatusCode, Json<Todo>), LegacyError> {
    let title = input.title.trim();
    if title.is_empty() {
        return Err(LegacyError::bad_request("title cannot be empty"));
    }

    let row = sqlx::query_as::<_, TodoRow>(
        "INSERT INTO todos (id, title) VALUES ($1, $2) RETURNING id, title, completed",
    )
    .bind(Uuid::new_v4())
    .bind(title)
    .fetch_one(&state.db)
    .await?;

    Ok((StatusCode::CREATED, Json(row.into())))
}

async fn toggle_todo(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Todo>, LegacyError> {
    let row = sqlx::query_as::<_, TodoRow>(
        "UPDATE todos SET completed = NOT completed WHERE id = $1 RETURNING id, title, completed",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| LegacyError::not_found("todo not found"))?;

    Ok(Json(row.into()))
}

async fn delete_todo(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, LegacyError> {
    let result = sqlx::query("DELETE FROM todos WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;

    match result.rows_affected() {
        0 => Err(LegacyError::not_found("todo not found")),
        _ => Ok(StatusCode::NO_CONTENT),
    }
}

struct LegacyError {
    status: StatusCode,
    message: String,
}

impl LegacyError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }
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
mod tests {
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
        response::Response,
    };
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use shared::{
        AuditEventRecord, AuthorizationServerMetadata, BootstrapHandoff, CapabilityManifest,
        CompleteConsoleLoginRequest, ConsoleCapability, ConsoleLoginStart, ConsolePermission,
        ConsoleSessionEstablished, ConsoleSessionResolution, ControlErrorResponse, CreateTodo,
        CreatedClientSecret, InteractionCompletion, JwkSet, LifecycleStatus, OAuthClient,
        OperatorContext, Page, Realm, RedirectUri, ResolveConsoleSessionRequest, ResourceServer,
        RevokeConsoleSessionRequest, Scope, SecretInput, SigningKeyMetadata,
        StartConsoleLoginRequest, Todo, TokenResponse,
    };
    use sqlx::PgPool;
    use tower::ServiceExt;

    use super::{
        AppState, app,
        audit::{self, AuditEvent, AuditMetadata},
        config::SecurityConfig,
        control::verify_client_secret,
    };

    const ADMIN_TOKEN: &str = "01234567890123456789012345678901";

    fn test_app(pool: PgPool) -> Router {
        app(AppState::from_config(
            pool,
            SecurityConfig::for_tests(ADMIN_TOKEN),
        ))
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        authenticated: bool,
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if authenticated {
            builder = builder.header("authorization", format!("Bearer {ADMIN_TOKEN}"));
        }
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

    async fn send_bearer(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        token: &str,
    ) -> Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"));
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

    fn realm_body(slug: &str) -> Value {
        json!({
            "slug": slug,
            "name": format!("Realm {slug}"),
            "issuer": format!("http://localhost:3001/realms/{slug}")
        })
    }

    async fn create_realm(app: &Router, slug: &str) -> Realm {
        let response = send(
            app,
            Method::POST,
            "/v1/realms",
            Some(realm_body(slug)),
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        decode(response).await
    }

    async fn issue_role_token(
        pool: &PgPool,
        state: &AppState,
        label: &str,
        role_id: &str,
        realm_id: Option<&str>,
    ) -> (String, String, String) {
        let operator_id = format!("opr_{label}");
        let session_id = format!("ses_{label}");
        let token_id = format!("atk_{label}");
        let assignment_id = format!("ora_{label}");
        let token = format!("atk.{label}.01234567890123456789012345678901");
        let session_secret = format!("ses.{label}.01234567890123456789012345678901");
        let revision: i64 =
            sqlx::query_scalar("SELECT revision FROM authorization_state WHERE singleton=TRUE")
                .fetch_one(pool)
                .await
                .unwrap();
        sqlx::query(
            "INSERT INTO operator_principals(id,login_name,display_name)
             VALUES($1,$2,$3)",
        )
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
        .bind(assignment_id)
        .bind(&operator_id)
        .bind(role_id)
        .bind(realm_id)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO operator_sessions(id,operator_id,client_id,realm_id,session_verifier,
             authorization_revision,expires_at)
             VALUES($1,$2,'cli_console','rlm_control',$3,$4,NOW()+INTERVAL '1 hour')",
        )
        .bind(&session_id)
        .bind(&operator_id)
        .bind(super::operator::verifier(state, session_secret.as_bytes()).unwrap())
        .bind(revision)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO operator_access_tokens(id,token_verifier,session_id,operator_id,client_id,
             audience,authorization_revision,session_revision,scopes,expires_at)
             VALUES($1,$2,$3,$4,'cli_console','auth360-management',$5,1,
               ARRAY['auth360.management'],NOW()+INTERVAL '10 minutes')",
        )
        .bind(token_id)
        .bind(super::operator::verifier(state, token.as_bytes()).unwrap())
        .bind(&session_id)
        .bind(&operator_id)
        .bind(revision)
        .execute(pool)
        .await
        .unwrap();
        (operator_id, session_id, token)
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn capability_discovery_is_authenticated_and_explicit(pool: PgPool) {
        let app = test_app(pool);
        let denied = send(&app, Method::GET, "/v1/capabilities", None, false).await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        let response = send(&app, Method::GET, "/v1/capabilities", None, true).await;
        assert_eq!(response.status(), StatusCode::OK);
        let manifest: CapabilityManifest = decode(response).await;
        assert!(manifest.supports(ConsoleCapability::RealmManagement));
        assert!(manifest.supports(ConsoleCapability::SecurityAuditQuery));
        assert!(manifest.supports(ConsoleCapability::OperatorAuthentication));
        assert!(manifest.supports(ConsoleCapability::UserRead));
        assert!(manifest.supports(ConsoleCapability::UserManagement));
        assert!(manifest.supports(ConsoleCapability::UserPasswordCredentials));
        assert!(!manifest.supports(ConsoleCapability::PrincipalManagement));
        assert!(!manifest.supports(ConsoleCapability::AgentRegistry));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn capability_discovery_omits_identity_when_feature_is_disabled(pool: PgPool) {
        let mut security = SecurityConfig::for_tests(ADMIN_TOKEN);
        security.principal_identity_enabled = false;
        security.user_credential_pepper = None;
        let app = app(AppState::from_config(pool, security));

        let manifest: CapabilityManifest =
            decode(send(&app, Method::GET, "/v1/capabilities", None, true).await).await;
        assert!(!manifest.supports(ConsoleCapability::UserRead));
        assert!(!manifest.supports(ConsoleCapability::UserManagement));
        assert!(!manifest.supports(ConsoleCapability::UserPasswordCredentials));
        assert!(!manifest.supports(ConsoleCapability::PrincipalManagement));
        assert!(!manifest.supports(ConsoleCapability::AgentRegistry));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn legacy_control_auth_supplies_management_context(pool: PgPool) {
        let mut security = SecurityConfig::for_tests(ADMIN_TOKEN);
        security.operator_access_enabled = false;
        security.legacy_bootstrap_enabled = false;
        let app = app(AppState::from_config(pool, security));

        let realm = create_realm(&app, "legacy-control").await;
        let response = send(&app, Method::GET, "/v1/realms?limit=100", None, true).await;

        assert_eq!(response.status(), StatusCode::OK);
        let realms: Page<Realm> = decode(response).await;
        assert_eq!(realms.items.len(), 1);
        assert_eq!(realms.items[0].id, realm.id);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn creates_and_lists_a_todo(pool: PgPool) {
        let app = app(AppState::new(pool));
        let request = Request::post("/api/todos")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&CreateTodo {
                    title: "Ship it".into(),
                })
                .unwrap(),
            ))
            .unwrap();

        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        let response = app
            .oneshot(Request::get("/api/todos").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let todos: Vec<Todo> = serde_json::from_slice(&body).unwrap();

        assert_eq!(todos.len(), 1);
        assert_eq!(todos[0].title, "Ship it");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn rejects_an_empty_title(pool: PgPool) {
        let request = Request::post("/api/todos")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"title":"   "}"#))
            .unwrap();

        let response = app(AppState::new(pool)).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn control_plane_requires_valid_bearer_token(pool: PgPool) {
        let app = app(AppState::from_config(
            pool,
            SecurityConfig::for_tests(ADMIN_TOKEN),
        ));
        let request = || {
            Request::post("/v1/realms")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"slug":"test","name":"Test","issuer":"http://localhost:3001/realms/test"}"#,
                ))
                .unwrap()
        };

        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let mut invalid = request();
        invalid
            .headers_mut()
            .insert("authorization", "Bearer invalid".parse().unwrap());
        let response = app.clone().oneshot(invalid).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let mut valid = request();
        valid.headers_mut().insert(
            "authorization",
            format!("Bearer {ADMIN_TOKEN}").parse().unwrap(),
        );
        let response = app.oneshot(valid).await.unwrap();
        assert_ne!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn realm_revision_constraints_and_atomic_audit_hold(pool: PgPool) {
        let app = test_app(pool.clone());
        let realm = create_realm(&app, "alpha").await;
        assert_eq!(realm.revision, 1);

        let duplicate = send(
            &app,
            Method::POST,
            "/v1/realms",
            Some(realm_body("alpha")),
            true,
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);

        let invalid_issuer = send(
            &app,
            Method::POST,
            "/v1/realms",
            Some(json!({
                "slug": "invalid-issuer",
                "name": "Invalid issuer",
                "issuer": "http://public.example/realms/invalid-issuer"
            })),
            true,
        )
        .await;
        assert_eq!(invalid_issuer.status(), StatusCode::BAD_REQUEST);

        let stale = send(
            &app,
            Method::PATCH,
            &format!("/v1/realms/{}", realm.id),
            Some(json!({
                "expected_revision": 0,
                "name": "Changed",
                "status": "active",
                "security": realm.security
            })),
            true,
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);
        let stale_error: ControlErrorResponse = decode(stale).await;
        assert_eq!(stale_error.error.current_revision, Some(realm.revision));

        let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(audit_count, 1);
        assert!(
            sqlx::query("UPDATE audit_events SET outcome = 'deny'")
                .execute(&pool)
                .await
                .is_err()
        );

        let rollback_id = "rlm_00000000000000000000000000000000";
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO realms (id, slug, name, issuer, security_config)
             VALUES ($1, 'rollback', 'Rollback', 'https://auth.example/rollback', '{}')",
        )
        .bind(rollback_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
        let result = audit::append(
            &mut transaction,
            AuditEvent {
                realm_id: rollback_id,
                event_type: "realm.created",
                object_type: "realm",
                object_id: &"x".repeat(129),
                metadata: AuditMetadata::default(),
            },
        )
        .await;
        assert!(result.is_err());
        transaction.rollback().await.unwrap();
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realms WHERE id = $1)")
            .bind(rollback_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(!exists);

        let disabled: Realm = decode(
            send(
                &app,
                Method::PATCH,
                &format!("/v1/realms/{}", realm.id),
                Some(json!({
                    "expected_revision": realm.revision,
                    "name": realm.name,
                    "status": "disabled",
                    "security": realm.security
                })),
                true,
            )
            .await,
        )
        .await;
        assert_eq!(disabled.status, LifecycleStatus::Disabled);
    }

    /// The console's first usable operator journey, in the order the BFF issues it:
    /// select a realm, register a Client, manage its exact redirects and one-time
    /// credentials, publish a Resource and Scope, grant access, rotate a signing key,
    /// then read the resulting audit trail and public metadata back.
    #[sqlx::test(migrations = "./migrations")]
    async fn an_operator_can_complete_the_enabled_console_journey(pool: PgPool) {
        let state = AppState::from_config(pool, SecurityConfig::for_tests(ADMIN_TOKEN));
        let app = app(state.clone());

        let manifest: CapabilityManifest =
            decode(send(&app, Method::GET, "/v1/capabilities", None, true).await).await;
        assert!(manifest.supports(ConsoleCapability::RealmManagement));

        // 1. Create a realm, then select it the way the shell's realm switcher does.
        let realm = create_realm(&app, "journey").await;
        let realms: Page<Realm> =
            decode(send(&app, Method::GET, "/v1/realms?limit=50", None, true).await).await;
        assert!(realms.items.iter().any(|item| item.id == realm.id));
        let selected: Realm = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms/{}", realm.id),
                None,
                true,
            )
            .await,
        )
        .await;
        assert_eq!(selected.issuer, realm.issuer);

        // 2. Register a confidential OAuth Client and find it through the list the
        //    Clients page renders.
        let client: OAuthClient = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/{}/clients", realm.id),
                Some(json!({
                    "name": "Journey backend",
                    "client_type": "confidential",
                    "token_endpoint_auth_method": "client_secret_basic",
                    "grant_types": ["client_credentials"]
                })),
                true,
            )
            .await,
        )
        .await;
        let filtered: Page<OAuthClient> = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms/{}/clients?search=Journey&limit=25", realm.id),
                None,
                true,
            )
            .await,
        )
        .await;
        assert_eq!(filtered.items.len(), 1);
        assert_eq!(filtered.items[0].id, client.id);

        // 3. Manage exact redirect URIs.
        let redirects_uri = format!(
            "/v1/realms/{}/clients/{}/redirect-uris",
            realm.id, client.id
        );
        let redirect: RedirectUri = decode(
            send(
                &app,
                Method::POST,
                &redirects_uri,
                Some(json!({ "redirect_uri": "https://journey.example/callback" })),
                true,
            )
            .await,
        )
        .await;
        assert_eq!(redirect.redirect_uri, "https://journey.example/callback");
        assert_eq!(
            send(
                &app,
                Method::DELETE,
                &format!("{redirects_uri}/{}", redirect.id),
                None,
                true
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );

        // 4. Issue a one-time credential, prove it authenticates, then revoke it.
        let credentials_uri = format!("/v1/realms/{}/clients/{}/credentials", realm.id, client.id);
        let created: CreatedClientSecret = decode(
            send(
                &app,
                Method::POST,
                &credentials_uri,
                Some(json!({ "expires_at": null })),
                true,
            )
            .await,
        )
        .await;
        assert!(
            verify_client_secret(&state, &realm.id, &created.secret)
                .await
                .unwrap()
        );
        assert_eq!(
            send(
                &app,
                Method::DELETE,
                &format!("{credentials_uri}/{}", created.credential.id),
                None,
                true
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        assert!(
            !verify_client_secret(&state, &realm.id, &created.secret)
                .await
                .unwrap()
        );

        // 5. Publish a Resource Server and a Scope it owns.
        let resource: ResourceServer = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/{}/resource-servers", realm.id),
                Some(json!({ "name": "Journey API", "audience": "https://journey.example/api" })),
                true,
            )
            .await,
        )
        .await;
        let scope: Scope = decode(
            send(
                &app,
                Method::POST,
                &format!(
                    "/v1/realms/{}/resource-servers/{}/scopes",
                    realm.id, resource.id
                ),
                Some(json!({ "name": "journey.read", "description": "Read journey data" })),
                true,
            )
            .await,
        )
        .await;

        // 6. Grant the Client access to that Scope, then withdraw it.
        let assignment_uri = format!(
            "/v1/realms/{}/clients/{}/allowed-scopes/{}",
            realm.id, client.id, scope.id
        );
        assert_eq!(
            send(&app, Method::PUT, &assignment_uri, None, true)
                .await
                .status(),
            StatusCode::OK
        );
        let allowed: Page<shared::ClientAllowedScope> = decode(
            send(
                &app,
                Method::GET,
                &format!(
                    "/v1/realms/{}/clients/{}/allowed-scopes",
                    realm.id, client.id
                ),
                None,
                true,
            )
            .await,
        )
        .await;
        assert_eq!(allowed.items.len(), 1);
        assert_eq!(allowed.items[0].scope_id, scope.id);
        assert_eq!(
            send(&app, Method::DELETE, &assignment_uri, None, true)
                .await
                .status(),
            StatusCode::NO_CONTENT
        );

        // 7. Rotate a signing key: stage, inspect public metadata, then activate.
        let keys_uri = format!("/v1/realms/{}/signing-keys", realm.id);
        let staged: SigningKeyMetadata = decode(
            send(
                &app,
                Method::POST,
                &keys_uri,
                Some(json!({ "algorithm": "es256" })),
                true,
            )
            .await,
        )
        .await;
        let fetched: SigningKeyMetadata = decode(
            send(
                &app,
                Method::GET,
                &format!("{keys_uri}/{}", staged.id),
                None,
                true,
            )
            .await,
        )
        .await;
        assert_eq!(fetched.kid, staged.kid);
        assert!(
            serde_json::to_string(&fetched)
                .unwrap()
                .find("\"d\":")
                .is_none()
        );
        assert_eq!(
            send(
                &app,
                Method::POST,
                &format!("{keys_uri}/{}/activate", staged.id),
                None,
                true
            )
            .await
            .status(),
            StatusCode::OK
        );
        let listed_keys: Page<SigningKeyMetadata> =
            decode(send(&app, Method::GET, &keys_uri, None, true).await).await;
        assert!(listed_keys.items.iter().any(|key| key.id == staged.id));

        // 8. Filter the audit log the way the Audit page's URL state does, and page it.
        let audit_uri = format!("/v1/realms/{}/audit-events", realm.id);
        let client_events: Page<AuditEventRecord> = decode(
            send(
                &app,
                Method::GET,
                &format!(
                    "{audit_uri}?object_type=client&object_id={}&limit=25",
                    client.id
                ),
                None,
                true,
            )
            .await,
        )
        .await;
        assert!(!client_events.items.is_empty());
        assert!(
            client_events
                .items
                .iter()
                .all(|event| event.object_id == client.id && event.realm_id == realm.id)
        );

        let first: Page<AuditEventRecord> = decode(
            send(
                &app,
                Method::GET,
                &format!("{audit_uri}?limit=2"),
                None,
                true,
            )
            .await,
        )
        .await;
        assert_eq!(first.items.len(), 2);
        let cursor = first
            .next_cursor
            .expect("the journey produced more than one page of evidence");
        let second: Page<AuditEventRecord> = decode(
            send(
                &app,
                Method::GET,
                &format!("{audit_uri}?limit=2&cursor={cursor}"),
                None,
                true,
            )
            .await,
        )
        .await;
        assert!(
            second
                .items
                .iter()
                .all(|event| !first.items.iter().any(|seen| seen.id == event.id))
        );

        // 9. Inspect the public metadata and JWKS the Developer page renders.
        let metadata: AuthorizationServerMetadata = decode(
            send(
                &app,
                Method::GET,
                "/.well-known/oauth-authorization-server/realms/journey",
                None,
                false,
            )
            .await,
        )
        .await;
        assert_eq!(metadata.issuer, realm.issuer);
        assert_eq!(metadata.jwks_uri, format!("{}/jwks.json", realm.issuer));

        let jwks: JwkSet =
            decode(send(&app, Method::GET, "/realms/journey/jwks.json", None, false).await).await;
        assert_eq!(jwks.keys.len(), 1);
        let published = serde_json::to_string(&jwks).unwrap();
        assert!(published.contains(&staged.kid));
        assert!(!published.contains("\"d\":"));
        assert!(!published.contains(&created.secret));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn realm_state_is_isolated_and_platform_operations_stay_guarded(pool: PgPool) {
        let app = test_app(pool.clone());
        let realm_a = create_realm(&app, "isolation-a").await;
        let realm_b = create_realm(&app, "isolation-b").await;

        let client: OAuthClient = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/{}/clients", realm_a.id),
                Some(json!({
                    "name": "Owned by A",
                    "client_type": "public",
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code"]
                })),
                true,
            )
            .await,
        )
        .await;
        let resource: ResourceServer = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/{}/resource-servers", realm_a.id),
                Some(json!({ "name": "Owned by A", "audience": "https://a.example/api" })),
                true,
            )
            .await,
        )
        .await;
        let key: SigningKeyMetadata = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/{}/signing-keys", realm_a.id),
                Some(json!({ "algorithm": "es256" })),
                true,
            )
            .await,
        )
        .await;

        // A console route that substitutes another realm must not reach realm A's
        // objects, and must not distinguish them from objects that never existed.
        for uri in [
            format!("/v1/realms/{}/clients/{}", realm_b.id, client.id),
            format!("/v1/realms/{}/resource-servers/{}", realm_b.id, resource.id),
            format!("/v1/realms/{}/signing-keys/{}", realm_b.id, key.id),
        ] {
            let foreign = send(&app, Method::GET, &uri, None, true).await;
            assert_eq!(foreign.status(), StatusCode::NOT_FOUND, "{uri}");
            let missing = send(
                &app,
                Method::GET,
                &uri.replace(&realm_b.id, "rlm_absent"),
                None,
                true,
            )
            .await;
            assert_eq!(missing.status(), StatusCode::NOT_FOUND, "{uri}");
        }

        // Disabling a realm is a lifecycle change, not a deletion: it stays listed
        // with honest status while stopping public advertisement.
        let disabled: Realm = decode(
            send(
                &app,
                Method::PATCH,
                &format!("/v1/realms/{}", realm_a.id),
                Some(json!({
                    "expected_revision": realm_a.revision,
                    "name": realm_a.name,
                    "status": "disabled",
                    "security": realm_a.security
                })),
                true,
            )
            .await,
        )
        .await;
        assert_eq!(disabled.status, LifecycleStatus::Disabled);
        assert_eq!(disabled.revision, realm_a.revision + 1);

        let listed: Page<Realm> =
            decode(send(&app, Method::GET, "/v1/realms?limit=50", None, true).await).await;
        let stored = listed
            .items
            .iter()
            .find(|item| item.id == realm_a.id)
            .expect("a disabled realm remains visible to platform operators");
        assert_eq!(stored.status, LifecycleStatus::Disabled);
        assert_eq!(
            send(
                &app,
                Method::GET,
                "/.well-known/oauth-authorization-server/realms/isolation-a",
                None,
                false
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );

        // Platform operations are unreachable, not merely unauthenticated, when the
        // deployment has not enabled the control plane at all.
        let without_control = super::app(AppState::new(pool));
        for (method, uri) in [
            (Method::GET, "/v1/realms"),
            (Method::POST, "/v1/realms"),
            (Method::GET, "/v1/capabilities"),
        ] {
            let response = send(&without_control, method, uri, None, true).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn client_administration_validates_input_and_never_discloses_secrets(pool: PgPool) {
        let app = test_app(pool);
        let realm = create_realm(&app, "client-safety").await;
        let clients_uri = format!("/v1/realms/{}/clients", realm.id);

        // A public client can never be offered or assigned a secret-bearing method.
        let public_with_secret = send(
            &app,
            Method::POST,
            &clients_uri,
            Some(json!({
                "name": "Impossible",
                "client_type": "public",
                "token_endpoint_auth_method": "client_secret_basic",
                "grant_types": ["authorization_code"]
            })),
            true,
        )
        .await;
        assert_eq!(public_with_secret.status(), StatusCode::BAD_REQUEST);

        let legacy_grant = send(
            &app,
            Method::POST,
            &clients_uri,
            Some(json!({
                "name": "Legacy",
                "client_type": "confidential",
                "token_endpoint_auth_method": "client_secret_basic",
                "grant_types": ["implicit"]
            })),
            true,
        )
        .await;
        assert_eq!(legacy_grant.status(), StatusCode::BAD_REQUEST);

        let confidential_body = json!({
            "name": "Backend",
            "client_type": "confidential",
            "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["client_credentials"]
        });
        let unauthenticated = send(
            &app,
            Method::POST,
            &clients_uri,
            Some(confidential_body.clone()),
            false,
        )
        .await;
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

        let client: OAuthClient = decode(
            send(
                &app,
                Method::POST,
                &clients_uri,
                Some(confidential_body),
                true,
            )
            .await,
        )
        .await;
        let public_client: OAuthClient = decode(
            send(
                &app,
                Method::POST,
                &clients_uri,
                Some(json!({
                    "name": "Browser app",
                    "client_type": "public",
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code"]
                })),
                true,
            )
            .await,
        )
        .await;
        assert!(public_client.require_pkce);

        // Redirect URIs differing only by a trailing slash are separate exact values,
        // so removing one must leave the other matching.
        let redirects_uri = format!(
            "/v1/realms/{}/clients/{}/redirect-uris",
            realm.id, client.id
        );
        let mut registered = Vec::new();
        for uri in [
            "https://app.example/callback",
            "https://app.example/callback/",
        ] {
            let created: RedirectUri = decode(
                send(
                    &app,
                    Method::POST,
                    &redirects_uri,
                    Some(json!({ "redirect_uri": uri })),
                    true,
                )
                .await,
            )
            .await;
            assert_eq!(created.redirect_uri, uri, "exact values are not normalized");
            registered.push(created);
        }
        let removed = send(
            &app,
            Method::DELETE,
            &format!("{redirects_uri}/{}", registered[0].id),
            None,
            true,
        )
        .await;
        assert_eq!(removed.status(), StatusCode::NO_CONTENT);
        let remaining: Vec<RedirectUri> =
            decode(send(&app, Method::GET, &redirects_uri, None, true).await).await;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].redirect_uri, "https://app.example/callback/");

        // A public client has no credential path at all.
        let public_secret = send(
            &app,
            Method::POST,
            &format!(
                "/v1/realms/{}/clients/{}/credentials",
                realm.id, public_client.id
            ),
            Some(json!({ "expires_at": null })),
            true,
        )
        .await;
        assert_eq!(public_secret.status(), StatusCode::BAD_REQUEST);

        // The one-time secret exists only in the creation response. It must not
        // reappear in the client projection, its metadata, or any error body.
        let credentials_uri = format!("/v1/realms/{}/clients/{}/credentials", realm.id, client.id);
        let created: CreatedClientSecret = decode(
            send(
                &app,
                Method::POST,
                &credentials_uri,
                Some(json!({ "expires_at": null })),
                true,
            )
            .await,
        )
        .await;
        let secret = created.secret.clone();
        assert!(!secret.is_empty());
        assert!(!format!("{created:?}").contains(&secret));

        for uri in [
            credentials_uri.clone(),
            format!("/v1/realms/{}/clients/{}", realm.id, client.id),
            format!("/v1/realms/{}/audit-events?limit=50", realm.id),
        ] {
            let response = send(&app, Method::GET, &uri, None, true).await;
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert!(
                !String::from_utf8_lossy(&bytes).contains(&secret),
                "{uri} disclosed a client secret"
            );
        }

        let conflict = send(
            &app,
            Method::DELETE,
            &format!("{credentials_uri}/crd_absent"),
            None,
            true,
        )
        .await;
        assert_eq!(conflict.status(), StatusCode::NOT_FOUND);
        let bytes = to_bytes(conflict.into_body(), usize::MAX).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(&secret));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn kernel_collections_are_bounded_stable_and_realm_scoped(pool: PgPool) {
        let app = test_app(pool);
        let realm_a = create_realm(&app, "collection-a").await;
        let realm_b = create_realm(&app, "collection-b").await;

        let first: Page<Realm> =
            decode(send(&app, Method::GET, "/v1/realms?limit=1", None, true).await).await;
        assert_eq!(first.items.len(), 1);
        let cursor = first.next_cursor.expect("a second realm produces a cursor");
        let second: Page<Realm> = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms?limit=1&cursor={cursor}"),
                None,
                true,
            )
            .await,
        )
        .await;
        assert_eq!(second.items.len(), 1);
        assert_ne!(first.items[0].id, second.items[0].id);

        let client: OAuthClient = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/{}/clients", realm_a.id),
                Some(json!({
                    "name": "Scoped client",
                    "client_type": "public",
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code"]
                })),
                true,
            )
            .await,
        )
        .await;
        let clients: Page<OAuthClient> = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms/{}/clients", realm_b.id),
                None,
                true,
            )
            .await,
        )
        .await;
        assert!(clients.items.is_empty());
        assert!(!clients.items.iter().any(|item| item.id == client.id));

        let audit: Page<AuditEventRecord> = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms/{}/audit-events?limit=10", realm_a.id),
                None,
                true,
            )
            .await,
        )
        .await;
        assert!(audit.items.iter().all(|event| event.realm_id == realm_a.id));
        let event = audit.items.first().expect("client creation is audited");
        let detail: AuditEventRecord = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/realms/{}/audit-events/{}", realm_a.id, event.id),
                None,
                true,
            )
            .await,
        )
        .await;
        assert_eq!(detail.id, event.id);
        assert_eq!(detail.realm_id, realm_a.id);
        let foreign_detail = send(
            &app,
            Method::GET,
            &format!("/v1/realms/{}/audit-events/{}", realm_b.id, event.id),
            None,
            true,
        )
        .await;
        assert_eq!(foreign_detail.status(), StatusCode::NOT_FOUND);
        let invalid = send(
            &app,
            Method::GET,
            &format!("/v1/realms/{}/audit-events?outcome=allowed", realm_a.id),
            None,
            true,
        )
        .await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn client_secrets_redirects_and_cross_realm_scope_are_bounded(pool: PgPool) {
        let state = AppState::from_config(pool.clone(), SecurityConfig::for_tests(ADMIN_TOKEN));
        let app = app(state.clone());
        let realm_a = create_realm(&app, "client-a").await;
        let realm_b = create_realm(&app, "client-b").await;

        let response = send(
            &app,
            Method::POST,
            &format!("/v1/realms/{}/clients", realm_a.id),
            Some(json!({
                "name": "Backend",
                "client_type": "confidential",
                "token_endpoint_auth_method": "client_secret_basic",
                "grant_types": ["client_credentials"]
            })),
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let client: OAuthClient = decode(response).await;

        for uri in [
            "https://app.example/callback",
            "https://app.example/callback/",
        ] {
            let response = send(
                &app,
                Method::POST,
                &format!(
                    "/v1/realms/{}/clients/{}/redirect-uris",
                    realm_a.id, client.id
                ),
                Some(json!({ "redirect_uri": uri })),
                true,
            )
            .await;
            assert_eq!(response.status(), StatusCode::CREATED);
        }
        let wildcard = send(
            &app,
            Method::POST,
            &format!(
                "/v1/realms/{}/clients/{}/redirect-uris",
                realm_a.id, client.id
            ),
            Some(json!({ "redirect_uri": "https://*.example/callback" })),
            true,
        )
        .await;
        assert_eq!(wildcard.status(), StatusCode::BAD_REQUEST);

        let response = send(
            &app,
            Method::POST,
            &format!(
                "/v1/realms/{}/clients/{}/credentials",
                realm_a.id, client.id
            ),
            Some(json!({ "expires_at": null })),
            true,
        )
        .await;
        let created: CreatedClientSecret = decode(response).await;
        assert!(
            verify_client_secret(&state, &realm_a.id, &created.secret)
                .await
                .unwrap()
        );
        assert!(
            !verify_client_secret(&state, &realm_b.id, &created.secret)
                .await
                .unwrap()
        );
        let second_response = send(
            &app,
            Method::POST,
            &format!(
                "/v1/realms/{}/clients/{}/credentials",
                realm_a.id, client.id
            ),
            Some(json!({ "expires_at": null })),
            true,
        )
        .await;
        let second: CreatedClientSecret = decode(second_response).await;
        let revoked = send(
            &app,
            Method::DELETE,
            &format!(
                "/v1/realms/{}/clients/{}/credentials/{}",
                realm_a.id, client.id, created.credential.id
            ),
            None,
            true,
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
        assert!(
            !verify_client_secret(&state, &realm_a.id, &created.secret)
                .await
                .unwrap()
        );
        assert!(
            verify_client_secret(&state, &realm_a.id, &second.secret)
                .await
                .unwrap()
        );
        let listed = send(
            &app,
            Method::GET,
            &format!(
                "/v1/realms/{}/clients/{}/credentials",
                realm_a.id, client.id
            ),
            None,
            true,
        )
        .await;
        let bytes = to_bytes(listed.into_body(), usize::MAX).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(&created.secret));

        let resource_response = send(
            &app,
            Method::POST,
            &format!("/v1/realms/{}/resource-servers", realm_b.id),
            Some(json!({
                "name": "Calendar",
                "audience": "https://calendar.example/api"
            })),
            true,
        )
        .await;
        let resource: ResourceServer = decode(resource_response).await;
        let duplicate_resource = send(
            &app,
            Method::POST,
            &format!("/v1/realms/{}/resource-servers", realm_b.id),
            Some(json!({
                "name": "Duplicate Calendar",
                "audience": "https://calendar.example/api"
            })),
            true,
        )
        .await;
        assert_eq!(duplicate_resource.status(), StatusCode::CONFLICT);
        let unknown_resource = send(
            &app,
            Method::GET,
            &format!("/v1/realms/{}/resource-servers/res_missing", realm_b.id),
            None,
            true,
        )
        .await;
        assert_eq!(unknown_resource.status(), StatusCode::NOT_FOUND);
        let scope_response = send(
            &app,
            Method::POST,
            &format!(
                "/v1/realms/{}/resource-servers/{}/scopes",
                realm_b.id, resource.id
            ),
            Some(json!({
                "name": "calendar.events.read",
                "description": "Read calendar events"
            })),
            true,
        )
        .await;
        let scope: Scope = decode(scope_response).await;
        let duplicate_scope = send(
            &app,
            Method::POST,
            &format!(
                "/v1/realms/{}/resource-servers/{}/scopes",
                realm_b.id, resource.id
            ),
            Some(json!({
                "name": "calendar.events.read",
                "description": "Duplicate"
            })),
            true,
        )
        .await;
        assert_eq!(duplicate_scope.status(), StatusCode::CONFLICT);
        let cross_realm = send(
            &app,
            Method::PUT,
            &format!(
                "/v1/realms/{}/clients/{}/allowed-scopes/{}",
                realm_a.id, client.id, scope.id
            ),
            None,
            true,
        )
        .await;
        assert_eq!(cross_realm.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn signing_rotation_and_discovery_publish_only_public_state(pool: PgPool) {
        let app = test_app(pool.clone());
        let realm = create_realm(&app, "discovery").await;

        let create_key_uri = format!("/v1/realms/{}/signing-keys", realm.id);
        let first: SigningKeyMetadata = decode(
            send(
                &app,
                Method::POST,
                &create_key_uri,
                Some(json!({ "algorithm": "es256" })),
                true,
            )
            .await,
        )
        .await;
        let first_response = send(
            &app,
            Method::POST,
            &format!("/v1/realms/{}/signing-keys/{}/activate", realm.id, first.id),
            None,
            true,
        )
        .await;
        assert_eq!(first_response.status(), StatusCode::OK);
        let early_retirement = send(
            &app,
            Method::POST,
            &format!("/v1/realms/{}/signing-keys/{}/retire", realm.id, first.id),
            None,
            true,
        )
        .await;
        assert_eq!(early_retirement.status(), StatusCode::CONFLICT);

        let second: SigningKeyMetadata = decode(
            send(
                &app,
                Method::POST,
                &create_key_uri,
                Some(json!({ "algorithm": "es256" })),
                true,
            )
            .await,
        )
        .await;
        let third: SigningKeyMetadata = decode(
            send(
                &app,
                Method::POST,
                &create_key_uri,
                Some(json!({ "algorithm": "es256" })),
                true,
            )
            .await,
        )
        .await;
        let second_activation_uri = format!(
            "/v1/realms/{}/signing-keys/{}/activate",
            realm.id, second.id
        );
        let third_activation_uri =
            format!("/v1/realms/{}/signing-keys/{}/activate", realm.id, third.id);
        let second_activation = send(&app, Method::POST, &second_activation_uri, None, true);
        let third_activation = send(&app, Method::POST, &third_activation_uri, None, true);
        let (second_response, third_response) = tokio::join!(second_activation, third_activation);
        assert_eq!(second_response.status(), StatusCode::OK);
        assert_eq!(third_response.status(), StatusCode::OK);
        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM signing_keys WHERE realm_id = $1 AND status = 'active'",
        )
        .bind(&realm.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(active_count, 1);

        let mut request = Request::get("/.well-known/oauth-authorization-server/realms/discovery")
            .header("host", "evil.example")
            .body(Body::empty())
            .unwrap();
        request
            .headers_mut()
            .insert("x-forwarded-host", "evil.example".parse().unwrap());
        let metadata_response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(metadata_response.status(), StatusCode::OK);
        let metadata: AuthorizationServerMetadata = decode(metadata_response).await;
        assert_eq!(metadata.issuer, realm.issuer);
        assert!(!metadata.jwks_uri.contains("evil.example"));

        let jwks_response = send(
            &app,
            Method::GET,
            "/realms/discovery/jwks.json",
            None,
            false,
        )
        .await;
        let etag = jwks_response.headers().get("etag").cloned();
        assert!(etag.is_some());
        let jwks: JwkSet = decode(jwks_response).await;
        assert_eq!(jwks.keys.len(), 3);
        let bytes = serde_json::to_vec(&jwks).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("encrypted_private_key"));
        assert!(!text.contains("\"d\":"));

        let oidc = send(
            &app,
            Method::GET,
            "/realms/discovery/.well-known/openid-configuration",
            None,
            false,
        )
        .await;
        assert_eq!(oidc.status(), StatusCode::NOT_FOUND);

        create_realm(&app, "empty-jwks").await;
        let empty: JwkSet = decode(
            send(
                &app,
                Method::GET,
                "/realms/empty-jwks/jwks.json",
                None,
                false,
            )
            .await,
        )
        .await;
        assert!(empty.keys.is_empty());

        let unknown = send(
            &app,
            Method::GET,
            "/.well-known/oauth-authorization-server/realms/unknown",
            None,
            false,
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

        let disabled = send(
            &app,
            Method::PATCH,
            &format!("/v1/realms/{}", realm.id),
            Some(json!({
                "expected_revision": realm.revision,
                "name": realm.name,
                "status": "disabled",
                "security": realm.security
            })),
            true,
        )
        .await;
        assert_eq!(disabled.status(), StatusCode::OK);
        let disabled_metadata = send(
            &app,
            Method::GET,
            "/.well-known/oauth-authorization-server/realms/discovery",
            None,
            false,
        )
        .await;
        assert_eq!(disabled_metadata.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn operator_access_schema_is_verifier_only_scoped_and_seeded(pool: PgPool) {
        let roles: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operator_roles WHERE built_in")
            .fetch_one(&pool)
            .await
            .unwrap();
        let permissions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM management_permissions")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(roles, 6);
        assert_eq!(permissions as usize, ConsolePermission::ALL.len());

        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT indexname FROM pg_indexes WHERE schemaname=current_schema()
             AND indexname IN ('authorization_codes_expiry_idx','access_tokens_active_idx',
               'refresh_tokens_active_idx','operator_sessions_active_idx') ORDER BY indexname",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(indexes.len(), 4);

        let forbidden_secret_columns: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.columns
             WHERE table_schema=current_schema()
               AND table_name IN ('oauth_authorization_codes','operator_access_tokens',
                 'operator_refresh_tokens','oauth_authorization_interactions')
               AND column_name IN ('code','access_token','refresh_token','interaction')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(forbidden_secret_columns, 0);

        sqlx::query(
            "INSERT INTO realms(id,slug,name,issuer,security_config)
             VALUES('rlm_a','a','Realm A','http://localhost:3001/realms/a','{}'),
                   ('rlm_b','b','Realm B','http://localhost:3001/realms/b','{}')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oauth_clients(id,realm_id,name,client_type,token_endpoint_auth_method,grant_types)
             VALUES('cli_b','rlm_b','B','confidential','client_secret_basic',ARRAY['authorization_code'])",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO operator_principals(id,login_name,display_name)
             VALUES('opr_schema','schema.admin','Schema Admin')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let cross_realm_session = sqlx::query(
            "INSERT INTO operator_sessions(id,operator_id,client_id,realm_id,session_verifier,
             authorization_revision,expires_at)
             VALUES('ses_cross','opr_schema','cli_b','rlm_a',$1,1,NOW()+INTERVAL '1 hour')",
        )
        .bind(vec![7_u8; 32])
        .execute(&pool)
        .await;
        assert!(cross_realm_session.is_err());

        let realm_role_at_platform = sqlx::query(
            "INSERT INTO operator_role_assignments(id,operator_id,role_id,realm_id)
             VALUES('ora_bad','opr_schema','rol_auditor',NULL)",
        )
        .execute(&pool)
        .await;
        assert!(realm_role_at_platform.is_err());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn first_operator_oauth_refresh_logout_and_audit_journey(pool: PgPool) {
        sqlx::query(
            "INSERT INTO realms(id,slug,name,issuer,security_config)
             VALUES('rlm_control','control','Control Realm',
               'http://localhost:3001/realms/control',$1)",
        )
        .bind(serde_json::to_value(shared::RealmSecurityConfig::default()).unwrap())
        .execute(&pool)
        .await
        .unwrap();

        let app = test_app(pool.clone());
        let client: OAuthClient = decode(
            send(
                &app,
                Method::POST,
                "/v1/realms/rlm_control/clients",
                Some(json!({
                    "name": "Auth360 console BFF",
                    "client_type": "confidential",
                    "token_endpoint_auth_method": "client_secret_basic",
                    "grant_types": ["authorization_code", "refresh_token"]
                })),
                true,
            )
            .await,
        )
        .await;
        let redirect_uri = "http://localhost:3000/auth/callback";
        let redirect_response = send(
            &app,
            Method::POST,
            &format!("/v1/realms/rlm_control/clients/{}/redirect-uris", client.id),
            Some(json!({ "redirect_uri": redirect_uri })),
            true,
        )
        .await;
        assert_eq!(redirect_response.status(), StatusCode::CREATED);
        let created_secret: CreatedClientSecret = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/rlm_control/clients/{}/credentials", client.id),
                Some(json!({ "expires_at": null })),
                true,
            )
            .await,
        )
        .await;

        let initialized_response = send(
            &app,
            Method::POST,
            "/operator-access/initialize",
            Some(json!({
                "login_name": "Root.Operator",
                "display_name": "Root Operator",
                "password": "correct horse battery staple"
            })),
            true,
        )
        .await;
        assert_eq!(initialized_response.status(), StatusCode::CREATED);
        let initialized: BootstrapHandoff = decode(initialized_response).await;
        assert_eq!(initialized.operator.login_name, "root.operator");
        assert!(initialized.completed);

        let metadata: AuthorizationServerMetadata = decode(
            send(
                &app,
                Method::GET,
                "/.well-known/oauth-authorization-server/realms/control",
                None,
                false,
            )
            .await,
        )
        .await;
        assert_eq!(
            metadata.authorization_endpoint.as_deref(),
            Some("http://localhost:3001/realms/control/oauth2/authorize")
        );
        assert_eq!(
            metadata.token_endpoint.as_deref(),
            Some("http://localhost:3001/realms/control/oauth2/token")
        );
        assert_eq!(metadata.code_challenge_methods_supported, vec!["S256"]);

        let duplicate = send(
            &app,
            Method::POST,
            "/operator-access/initialize",
            Some(json!({
                "login_name": "second.operator",
                "display_name": "Second Operator",
                "password": "another correct horse battery"
            })),
            true,
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);

        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let state_value = "state-value-with-128-bits-minimum";
        let mut authorization_url =
            url::Url::parse("http://localhost/realms/control/oauth2/authorize").unwrap();
        authorization_url
            .query_pairs_mut()
            .append_pair("client_id", &client.id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", "openid auth360.management offline_access")
            .append_pair("state", state_value)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");

        let mut confused_redirect = authorization_url.clone();
        confused_redirect
            .query_pairs_mut()
            .clear()
            .append_pair("client_id", &client.id)
            .append_pair("redirect_uri", "http://localhost:3000/auth/callback/")
            .append_pair("response_type", "code")
            .append_pair("scope", "auth360.management offline_access")
            .append_pair("state", state_value)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        let confused_uri = format!(
            "{}?{}",
            confused_redirect.path(),
            confused_redirect.query().unwrap()
        );
        let confused = app
            .clone()
            .oneshot(Request::get(&confused_uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(confused.status(), StatusCode::BAD_REQUEST);
        assert!(confused.headers().get(header::LOCATION).is_none());

        let authorization_uri = format!(
            "{}?{}",
            authorization_url.path(),
            authorization_url.query().unwrap()
        );
        let authorization = app
            .clone()
            .oneshot(
                Request::get(&authorization_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authorization.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            authorization.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let login_location = authorization
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let interaction = url::Url::parse(login_location)
            .unwrap()
            .query_pairs()
            .find_map(|(key, value)| (key == "interaction").then(|| value.into_owned()))
            .unwrap();

        let basic = STANDARD.encode(format!("{}:{}", client.id, created_secret.secret));
        for _ in 0..5 {
            let rejected = app
                .clone()
                .oneshot(
                    Request::post("/realms/control/oauth2/interactions/authenticate")
                        .header("authorization", format!("Basic {basic}"))
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "interaction": interaction.clone(),
                                "login_name": "root.operator",
                                "password": "definitely the wrong password"
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
            let rejected_body = to_bytes(rejected.into_body(), usize::MAX).await.unwrap();
            assert!(
                !String::from_utf8(rejected_body.to_vec())
                    .unwrap()
                    .contains("definitely the wrong password")
            );
        }
        let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM operator_auth_attempts")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(attempts, 5);
        sqlx::query(
            "UPDATE operator_auth_attempts SET attempts=0,blocked_until=NULL,window_started_at=NOW()",
        )
        .execute(&pool)
        .await
        .unwrap();

        let completion_response = app
            .clone()
            .oneshot(
                Request::post("/realms/control/oauth2/interactions/authenticate")
                    .header("authorization", format!("Basic {basic}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "interaction": interaction,
                            "login_name": "ROOT.OPERATOR",
                            "password": "correct horse battery staple"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(completion_response.status(), StatusCode::OK);
        let completion: InteractionCompletion = decode(completion_response).await;
        let completion_url = url::Url::parse(&completion.redirect_uri).unwrap();
        assert_eq!(
            completion_url
                .query_pairs()
                .find_map(|(key, value)| (key == "state").then(|| value.into_owned()))
                .as_deref(),
            Some(state_value)
        );
        let code = completion_url
            .query_pairs()
            .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
            .unwrap();

        let code_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &code)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("code_verifier", verifier)
            .finish();
        let wrong_verifier_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &code)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair(
                "code_verifier",
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~",
            )
            .finish();
        let wrong_verifier = app
            .clone()
            .oneshot(
                Request::post("/realms/control/oauth2/token")
                    .header("authorization", format!("Basic {basic}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(wrong_verifier_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_verifier.status(), StatusCode::BAD_REQUEST);
        let exchange = || {
            app.clone().oneshot(
                Request::post("/realms/control/oauth2/token")
                    .header("authorization", format!("Basic {basic}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(code_form.clone()))
                    .unwrap(),
            )
        };
        let (first_exchange, second_exchange) = tokio::join!(exchange(), exchange());
        let first_exchange = first_exchange.unwrap();
        let second_exchange = second_exchange.unwrap();
        let (token_response, replayed_code) = if first_exchange.status() == StatusCode::OK {
            (first_exchange, second_exchange)
        } else {
            (second_exchange, first_exchange)
        };
        assert_eq!(token_response.status(), StatusCode::OK);
        assert_eq!(replayed_code.status(), StatusCode::BAD_REQUEST);
        let tokens: TokenResponse = decode(token_response).await;
        assert!(!format!("{tokens:?}").contains(&tokens.access_token.0));

        let context_response = app
            .clone()
            .oneshot(
                Request::get("/v1/operator-context")
                    .header("authorization", format!("Bearer {}", tokens.access_token.0))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(context_response.status(), StatusCode::OK);
        let operator_context: OperatorContext = decode(context_response).await;
        assert_eq!(
            operator_context.principal_id,
            Some(initialized.operator.id.clone())
        );
        assert!(operator_context.realm_ids.contains(&"rlm_control".into()));

        let managed_realm_response = app
            .clone()
            .oneshot(
                Request::post("/v1/realms")
                    .header("authorization", format!("Bearer {}", tokens.access_token.0))
                    .header("x-request-id", "operator-journey-1")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&realm_body("operator-managed")).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(managed_realm_response.status(), StatusCode::CREATED);
        let managed_realm: Realm = decode(managed_realm_response).await;
        let actor: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT actor_operator_id,correlation_id FROM audit_events
             WHERE realm_id=$1 AND event_type='realm.created'",
        )
        .bind(&managed_realm.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(actor.0.as_deref(), Some(initialized.operator.id.as_str()));
        assert_eq!(actor.1.as_deref(), Some("operator-journey-1"));

        let disabled = app
            .clone()
            .oneshot(
                Request::post("/v1/operator-access/bootstrap/disable")
                    .header("authorization", format!("Bearer {}", tokens.access_token.0))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disabled.status(), StatusCode::OK);
        assert_eq!(
            send(&app, Method::GET, "/v1/capabilities", None, true)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let refresh_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("refresh_token", &tokens.refresh_token.0)
            .finish();
        let refresh = || {
            app.clone().oneshot(
                Request::post("/realms/control/oauth2/token")
                    .header("authorization", format!("Basic {basic}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(refresh_form.clone()))
                    .unwrap(),
            )
        };
        let (first_refresh, second_refresh) = tokio::join!(refresh(), refresh());
        let first_refresh = first_refresh.unwrap();
        let second_refresh = second_refresh.unwrap();
        let (refreshed_response, replayed_refresh) = if first_refresh.status() == StatusCode::OK {
            (first_refresh, second_refresh)
        } else {
            (second_refresh, first_refresh)
        };
        assert_eq!(refreshed_response.status(), StatusCode::OK);
        assert_eq!(replayed_refresh.status(), StatusCode::BAD_REQUEST);
        let refreshed: TokenResponse = decode(refreshed_response).await;
        let replay_body = to_bytes(replayed_refresh.into_body(), usize::MAX)
            .await
            .unwrap();
        let replay_text = String::from_utf8(replay_body.to_vec()).unwrap();
        assert!(!replay_text.contains(&tokens.refresh_token.0));
        assert!(!replay_text.contains(&refreshed.refresh_token.0));

        let logout = app
            .clone()
            .oneshot(
                Request::post("/v1/operator-session/logout")
                    .header(
                        "authorization",
                        format!("Bearer {}", refreshed.access_token.0),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout.status(), StatusCode::OK);
        let after_logout = app
            .clone()
            .oneshot(
                Request::get("/v1/operator-context")
                    .header(
                        "authorization",
                        format!("Bearer {}", refreshed.access_token.0),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn console_session_vault_is_client_bound_verifier_only_and_revocable(pool: PgPool) {
        sqlx::query(
            "INSERT INTO realms(id,slug,name,issuer,security_config)
             VALUES('rlm_control','control','Control Realm',
               'http://localhost:3001/realms/control',$1)",
        )
        .bind(serde_json::to_value(shared::RealmSecurityConfig::default()).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let app = test_app(pool.clone());
        let client: OAuthClient = decode(
            send(
                &app,
                Method::POST,
                "/v1/realms/rlm_control/clients",
                Some(json!({
                    "name": "Auth360 console BFF",
                    "client_type": "confidential",
                    "token_endpoint_auth_method": "client_secret_basic",
                    "grant_types": ["authorization_code", "refresh_token"]
                })),
                true,
            )
            .await,
        )
        .await;
        let redirect_uri = "http://localhost:3000/auth/callback";
        assert_eq!(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/rlm_control/clients/{}/redirect-uris", client.id),
                Some(json!({ "redirect_uri": redirect_uri })),
                true,
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        let created_secret: CreatedClientSecret = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/realms/rlm_control/clients/{}/credentials", client.id),
                Some(json!({ "expires_at": null })),
                true,
            )
            .await,
        )
        .await;
        assert_eq!(
            send(
                &app,
                Method::POST,
                "/operator-access/initialize",
                Some(json!({
                    "login_name": "vault.operator",
                    "display_name": "Vault Operator",
                    "password": "correct horse battery staple"
                })),
                true,
            )
            .await
            .status(),
            StatusCode::CREATED
        );

        let basic = STANDARD.encode(format!("{}:{}", client.id, created_secret.secret));
        let state_value = "state_value_12345678901234567890";
        let pkce = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
        let start_response = app
            .clone()
            .oneshot(
                Request::post("/operator-console/sessions/start")
                    .header("authorization", format!("Basic {basic}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&StartConsoleLoginRequest {
                            state: SecretInput(state_value.into()),
                            pkce_verifier: SecretInput(pkce.into()),
                            redirect_uri: redirect_uri.into(),
                            return_to: "/realms".into(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_response.status(), StatusCode::OK);
        let start: ConsoleLoginStart = decode(start_response).await;
        assert!(!format!("{start:?}").contains(&start.pending_handle.0));
        let encrypted_pkce: Vec<u8> =
            sqlx::query_scalar("SELECT pkce_ciphertext FROM console_login_attempts")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            !encrypted_pkce
                .windows(pkce.len())
                .any(|window| window == pkce.as_bytes())
        );

        let authorization_url = url::Url::parse(&start.authorization_url).unwrap();
        let authorization_uri = format!(
            "{}?{}",
            authorization_url.path(),
            authorization_url.query().unwrap()
        );
        let authorization = app
            .clone()
            .oneshot(
                Request::get(&authorization_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authorization.status(), StatusCode::SEE_OTHER);
        let interaction = url::Url::parse(
            authorization
                .headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .unwrap()
        .query_pairs()
        .find_map(|(name, value)| (name == "interaction").then(|| value.into_owned()))
        .unwrap();
        let interaction_response = app
            .clone()
            .oneshot(
                Request::post("/realms/control/oauth2/interactions/authenticate")
                    .header("authorization", format!("Basic {basic}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "interaction": interaction,
                            "login_name": "vault.operator",
                            "password": "correct horse battery staple"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(interaction_response.status(), StatusCode::OK);
        let interaction_completion: InteractionCompletion = decode(interaction_response).await;
        let callback = url::Url::parse(&interaction_completion.redirect_uri).unwrap();
        let code = callback
            .query_pairs()
            .find_map(|(name, value)| (name == "code").then(|| value.into_owned()))
            .unwrap();
        let pending = start.pending_handle.0.clone();
        let completion_body = CompleteConsoleLoginRequest {
            pending_handle: SecretInput(pending.clone()),
            state: SecretInput(state_value.into()),
            code: SecretInput(code.clone()),
        };
        let mismatched_state = CompleteConsoleLoginRequest {
            pending_handle: SecretInput(pending.clone()),
            state: SecretInput("different_state_12345678901234567890".into()),
            code: SecretInput(code.clone()),
        };
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/operator-console/sessions/complete")
                        .header("authorization", format!("Basic {basic}"))
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&mismatched_state).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM console_login_attempts")
                .fetch_one(&pool)
                .await
                .unwrap(),
            1,
            "a state mismatch must not reveal or consume the pending attempt"
        );
        let complete_request = || {
            Request::post("/operator-console/sessions/complete")
                .header("authorization", format!("Basic {basic}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&completion_body).unwrap()))
                .unwrap()
        };
        let complete_response = app.clone().oneshot(complete_request()).await.unwrap();
        assert_eq!(complete_response.status(), StatusCode::OK);
        let established: ConsoleSessionEstablished = decode(complete_response).await;
        assert_eq!(established.return_to, "/realms");
        assert_ne!(established.session_handle.0, pending);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM console_login_attempts")
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            app.clone()
                .oneshot(complete_request())
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let direct_bearer = app
            .clone()
            .oneshot(
                Request::get("/v1/operator-context")
                    .header(
                        "authorization",
                        format!("Bearer {}", established.session_handle.0),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(direct_bearer.status(), StatusCode::UNAUTHORIZED);
        let resolve_body = ResolveConsoleSessionRequest {
            session_handle: established.session_handle.clone(),
        };
        let no_client = app
            .clone()
            .oneshot(
                Request::post("/operator-console/sessions/resolve")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&resolve_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_client.status(), StatusCode::UNAUTHORIZED);
        let resolved_response = app
            .clone()
            .oneshot(
                Request::post("/operator-console/sessions/resolve")
                    .header("authorization", format!("Basic {basic}"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&resolve_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resolved_response.status(), StatusCode::OK);
        let resolved: ConsoleSessionResolution = decode(resolved_response).await;
        assert_eq!(resolved.expires_in, 60);
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::get("/v1/operator-context")
                        .header(
                            "authorization",
                            format!("Bearer {}", resolved.access_token.0),
                        )
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        sqlx::query("UPDATE console_bff_sessions SET expires_at=NOW()")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/operator-console/sessions/resolve")
                        .header("authorization", format!("Basic {basic}"))
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resolve_body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        sqlx::query("UPDATE console_bff_sessions SET expires_at=NOW()+INTERVAL '5 minutes'")
            .execute(&pool)
            .await
            .unwrap();

        sqlx::query("UPDATE operator_principals SET status='disabled'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/operator-console/sessions/resolve")
                        .header("authorization", format!("Basic {basic}"))
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resolve_body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        sqlx::query("UPDATE operator_principals SET status='active'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE authorization_state SET revision=revision+1 WHERE singleton=TRUE")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/operator-console/sessions/resolve")
                        .header("authorization", format!("Basic {basic}"))
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resolve_body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let revoke_body = RevokeConsoleSessionRequest {
            session_handle: established.session_handle.clone(),
            csrf_token: established.csrf_token.clone(),
        };
        let revoked = app
            .clone()
            .oneshot(
                Request::post("/operator-console/sessions/revoke")
                    .header("authorization", format!("Basic {basic}"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&revoke_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::OK);
        let after_revoke = app
            .clone()
            .oneshot(
                Request::post("/operator-console/sessions/resolve")
                    .header("authorization", format!("Basic {basic}"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&resolve_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_revoke.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn first_operator_initialization_is_atomic_under_race(pool: PgPool) {
        sqlx::query(
            "INSERT INTO realms(id,slug,name,issuer,security_config)
             VALUES('rlm_control','control','Control Realm',
               'http://localhost:3001/realms/control',$1)",
        )
        .bind(serde_json::to_value(shared::RealmSecurityConfig::default()).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let app = test_app(pool.clone());
        let initialize = |login: &'static str| {
            let app = app.clone();
            async move {
                send(
                    &app,
                    Method::POST,
                    "/operator-access/initialize",
                    Some(json!({
                        "login_name": login,
                        "display_name": login,
                        "password": "correct horse battery staple"
                    })),
                    true,
                )
                .await
                .status()
            }
        };
        let (first, second) = tokio::join!(initialize("race.one"), initialize("race.two"));
        assert!(
            (first == StatusCode::CREATED && second == StatusCode::CONFLICT)
                || (first == StatusCode::CONFLICT && second == StatusCode::CREATED)
        );
        let operators: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operator_principals")
            .fetch_one(&pool)
            .await
            .unwrap();
        let assignments: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operator_role_assignments")
            .fetch_one(&pool)
            .await
            .unwrap();
        let audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE event_type='operator.bootstrap.completed'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((operators, assignments, audits), (1, 1, 1));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn built_in_roles_enforce_exact_platform_and_realm_actions(pool: PgPool) {
        let security = serde_json::to_value(shared::RealmSecurityConfig::default()).unwrap();
        sqlx::query(
            "INSERT INTO realms(id,slug,name,issuer,security_config) VALUES
             ('rlm_control','control','Control','http://localhost:3001/realms/control',$1),
             ('rlm_a','realm-a','Realm A','http://localhost:3001/realms/realm-a',$1),
             ('rlm_b','realm-b','Realm B','http://localhost:3001/realms/realm-b',$1)",
        )
        .bind(security)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oauth_clients(id,realm_id,name,client_type,token_endpoint_auth_method,grant_types)
             VALUES('cli_console','rlm_control','Console','confidential','client_secret_basic',
               ARRAY['authorization_code','refresh_token'])",
        )
        .execute(&pool)
        .await
        .unwrap();
        let state = AppState::from_config(pool.clone(), SecurityConfig::for_tests(ADMIN_TOKEN));
        let app = app(state.clone());

        let (_, _, platform) = issue_role_token(
            &pool,
            &state,
            "platform",
            "rol_platform_administrator",
            None,
        )
        .await;
        let (_, _, realm_admin) = issue_role_token(
            &pool,
            &state,
            "realm_admin",
            "rol_realm_administrator",
            Some("rlm_a"),
        )
        .await;
        let (_, _, security_admin) = issue_role_token(
            &pool,
            &state,
            "security_admin",
            "rol_security_administrator",
            Some("rlm_a"),
        )
        .await;
        let (developer_id, _, developer) =
            issue_role_token(&pool, &state, "developer", "rol_developer", Some("rlm_a")).await;
        let (_, _, agent) = issue_role_token(
            &pool,
            &state,
            "agent",
            "rol_agent_operator",
            Some("rlm_control"),
        )
        .await;
        let (_, auditor_session, auditor) =
            issue_role_token(&pool, &state, "auditor", "rol_auditor", Some("rlm_a")).await;

        assert_eq!(
            send_bearer(
                &app,
                Method::POST,
                "/v1/realms",
                Some(realm_body("platform-created")),
                &platform,
            )
            .await
            .status(),
            StatusCode::CREATED
        );

        let visible: Page<Realm> =
            decode(send_bearer(&app, Method::GET, "/v1/realms?limit=50", None, &realm_admin).await)
                .await;
        assert_eq!(
            visible
                .items
                .iter()
                .map(|realm| realm.id.as_str())
                .collect::<Vec<_>>(),
            vec!["rlm_a"]
        );
        assert_eq!(
            send_bearer(&app, Method::GET, "/v1/realms/rlm_b", None, &realm_admin,)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send_bearer(
                &app,
                Method::POST,
                "/v1/realms/rlm_a/clients",
                Some(json!({
                    "name": "Realm app",
                    "client_type": "confidential",
                    "token_endpoint_auth_method": "client_secret_basic",
                    "grant_types": ["client_credentials"]
                })),
                &realm_admin,
            )
            .await
            .status(),
            StatusCode::CREATED
        );

        assert_eq!(
            send_bearer(
                &app,
                Method::POST,
                "/v1/realms/rlm_a/resource-servers",
                Some(json!({ "name": "Developer API", "audience": "https://dev.example/api" })),
                &developer,
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            send_bearer(
                &app,
                Method::PATCH,
                "/v1/realms/rlm_a",
                Some(json!({
                    "expected_revision": 1,
                    "name": "Changed by developer",
                    "status": "active",
                    "security": shared::RealmSecurityConfig::default()
                })),
                &developer,
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        assert_eq!(
            send_bearer(&app, Method::GET, "/v1/realms/rlm_a", None, &auditor)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_bearer(
                &app,
                Method::POST,
                "/v1/realms/rlm_a/clients",
                Some(json!({
                    "name": "Forbidden auditor app",
                    "client_type": "confidential",
                    "token_endpoint_auth_method": "client_secret_basic",
                    "grant_types": ["client_credentials"]
                })),
                &auditor,
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        assert_eq!(
            send_bearer(
                &app,
                Method::GET,
                "/v1/realms/rlm_a/audit-events",
                None,
                &security_admin,
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_bearer(
                &app,
                Method::POST,
                "/v1/realms/rlm_a/signing-keys",
                Some(json!({ "algorithm": "es256" })),
                &security_admin,
            )
            .await
            .status(),
            StatusCode::CREATED
        );

        assert_eq!(
            send_bearer(&app, Method::GET, "/v1/agents", None, &agent)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send_bearer(
                &app,
                Method::POST,
                &format!("/v1/operator-sessions/{auditor_session}/revoke"),
                None,
                &agent,
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_bearer(&app, Method::GET, "/v1/realms/rlm_a", None, &auditor)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        assert_eq!(
            send_bearer(
                &app,
                Method::POST,
                &format!("/v1/operators/{developer_id}/disable"),
                None,
                &platform,
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_bearer(&app, Method::GET, "/v1/realms/rlm_a", None, &developer)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send_bearer(&app, Method::GET, "/v1/operator-context", None, &platform)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
