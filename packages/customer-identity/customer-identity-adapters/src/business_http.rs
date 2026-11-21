//! Customer HTTP authentication adapters; use cases remain in application/core.
use crate::{
    auth_config::AuthenticationConfig,
    identity_store::PgIdentityStore,
    transport::{ApiError, ExpectedRevision, PageQuery, SafeJson, trusted_source},
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use customer_identity_application::{
    account::{AccountOperations, ChangePassword},
    administration::AdministrationError,
};
use identity_core_adapters::{
    password::{Argon2Config, Argon2PasswordVerifier},
    session_token::SecureSessionTokenFactory,
};
use identity_core_application::{
    authentication::{
        input::{AttemptSource, LoginIdentifier, Password},
        model::SessionLifetime,
        password::{
            AuthenticatePassword, AuthenticatePasswordCommand, AuthenticatePasswordError,
            PasswordPorts,
        },
    },
    session::{token::SessionToken, validate::ValidateSession},
};
use identity_core_domain::{
    identity::{IdentityDirectoryId, IdentityScope},
    session::SessionId,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use utoipa::ToSchema;
use uuid::Uuid;

/// Composition of infrastructure behind application/core ports, without global state.
pub struct BusinessState {
    /// Trusted hosted UI origin, including an optional deployment mount path.
    pub(crate) ui_origin: Option<String>,
    /// Validated optional exact-origin passkey verifier and persisted RP revision.
    pub(crate) passkeys: Option<(Arc<identity_core_adapters::passkey::WebauthnPasskeys>, u64)>,
    /// Independently configured vault custody; no implicit signing-key fallback.
    /// Immutable namespace for connection ciphertext.
    pub(crate) deployment_id: uuid::Uuid,
    pub(crate) vault_custody: Option<Arc<crate::vault_config::VaultCustody>>,
    /// Provider administration and external authentication with independent capabilities.
    pub(crate) federation: Option<crate::provider_store::PgFederationStore>,
    /// Explicit configured signing custody and public-key administration.
    pub(crate) signing: Option<crate::signing_store::PgSigningStore>,
    /// Configured challenge/enrollment capability; absent means delivery is unconfigured.
    pub(crate) challenges: Option<
        crate::challenge_store::PgChallengeStore<
            identity_core_adapters::envelope::LocalSecretEnvelope,
        >,
    >,
    /// Scoped credential/session/account adapters.
    pub(crate) store: PgIdentityStore,
    /// One shared bounded password worker pool.
    pub(crate) passwords: Arc<Argon2PasswordVerifier>,
    /// Explicit trusted socket peer allowlist.
    pub(crate) trusted_proxies: Vec<IpAddr>,
    /// Immutable configured issuer origin.
    pub(crate) public_origin: String,
}
/// Startup validates persisted deployment identity before serving business traffic.
impl BusinessState {
    /// Selects passkey infrastructure before the state is shared with workers or
    /// routes. Missing/drifted installation settings fail without changing accounts.
    pub async fn configure_passkeys(
        self: Arc<Self>,
        settings: Option<&crate::passkey_config::PasskeyConfig>,
    ) -> Result<Arc<Self>, crate::config::ConfigError> {
        use identity_core_application::ports::opaque_token::{
            OpaqueTokenProtector, TokenContext, TokenPurpose,
        };
        use identity_core_domain::identity::IdentityId;
        let proof_key_binding = if settings.is_some() {
            let challenges = self.challenges.as_ref().ok_or(crate::config::ConfigError(
                "CUSTOMER_CHALLENGE_KEY passkey proof custody",
            ))?;
            let token = SessionToken::new("auth360-passkey-proof-key-v1".into())
                .map_err(|_| crate::config::ConfigError("passkey proof custody"))?;
            Some(
                *challenges
                    .protector
                    .derive(
                        TokenContext {
                            scope: IdentityScope::Management,
                            subject: IdentityId::from_uuid(self.deployment_id),
                            purpose: TokenPurpose::PasskeyKeyBinding,
                        },
                        &token,
                    )
                    .expose_bytes(),
            )
        } else {
            None
        };
        let revision = crate::passkey_config::PasskeyConfig::pin(
            &self.store.pool,
            settings,
            proof_key_binding,
        )
        .await?;
        let mut state = Arc::try_unwrap(self)
            .map_err(|_| crate::config::ConfigError("passkey state already shared"))?;
        state.passkeys = settings
            .zip(revision)
            .map(|(settings, revision)| (settings.verifier.clone(), revision));
        Ok(Arc::new(state))
    }
    /// Constructs crypto once and refuses origin drift rather than changing issuers.
    pub async fn initialize(
        pool: PgPool,
        config: &AuthenticationConfig,
    ) -> Result<Arc<Self>, AdministrationError> {
        Self::initialize_with_delivery(pool, config, None).await
    }
    /// Wires challenge custody only when the complete delivery configuration is present.
    pub async fn initialize_with_delivery(
        pool: PgPool,
        config: &AuthenticationConfig,
        delivery: Option<&crate::delivery_config::DeliveryConfig>,
    ) -> Result<Arc<Self>, AdministrationError> {
        Self::initialize_services(pool, config, delivery, None).await
    }
    /// Composes independently selected delivery and signing capabilities.
    pub async fn initialize_services(
        pool: PgPool,
        config: &AuthenticationConfig,
        delivery: Option<&crate::delivery_config::DeliveryConfig>,
        signing: Option<&crate::signing_config::SigningConfig>,
    ) -> Result<Arc<Self>, AdministrationError> {
        Self::initialize_observed(
            pool,
            config,
            delivery,
            signing,
            crate::telemetry::Measurements::disabled(),
        )
        .await
    }
    /// Composition-root entry point with deployment-owned operational instruments.
    pub async fn initialize_observed(
        pool: PgPool,
        config: &AuthenticationConfig,
        delivery: Option<&crate::delivery_config::DeliveryConfig>,
        signing: Option<&crate::signing_config::SigningConfig>,
        measurements: crate::telemetry::Measurements,
    ) -> Result<Arc<Self>, AdministrationError> {
        Self::initialize_with_vault(pool, config, delivery, signing, None, measurements).await
    }
    /// Composes optional independently keyed connection custody.
    pub async fn initialize_with_vault(
        pool: PgPool,
        config: &AuthenticationConfig,
        delivery: Option<&crate::delivery_config::DeliveryConfig>,
        signing: Option<&crate::signing_config::SigningConfig>,
        vault: Option<&crate::vault_config::VaultConfig>,
        measurements: crate::telemetry::Measurements,
    ) -> Result<Arc<Self>, AdministrationError> {
        let vault_custody = match vault {
            Some(config) => Some(Arc::new(
                crate::vault_config::VaultCustody::initialize(config)
                    .await
                    .map_err(|_| AdministrationError::Unavailable)?,
            )),
            None => None,
        };
        let store = PgIdentityStore::new(pool, &config.admin_key, &config.user_key);
        let passwords = Argon2PasswordVerifier::new(Argon2Config::default())
            .await
            .map_err(|_| AdministrationError::Unavailable)?;
        let mut tx = store
            .transaction()
            .await
            .map_err(|_| AdministrationError::Unavailable)?;
        sqlx::query("INSERT INTO customer_deployment(singleton,public_origin) VALUES (true,$1) ON CONFLICT(singleton) DO NOTHING").bind(&config.public_origin).execute(&mut *tx).await.map_err(|_|AdministrationError::Unavailable)?;
        let deployment_id: uuid::Uuid =
            sqlx::query_scalar("SELECT deployment_id FROM customer_installation WHERE singleton")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| AdministrationError::Unavailable)?;
        let origin: String =
            sqlx::query_scalar("SELECT public_origin FROM customer_deployment WHERE singleton")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| AdministrationError::Unavailable)?;
        if origin != config.public_origin {
            return Err(AdministrationError::Invalid);
        }
        tx.commit()
            .await
            .map_err(|_| AdministrationError::Unavailable)?;
        let passwords = Arc::new(passwords);
        let challenges = delivery
            .map(|config| {
                let envelope = identity_core_adapters::envelope::LocalSecretEnvelope::new(
                    &config.encryption_key,
                )
                .map_err(|_| AdministrationError::Unavailable)?;
                Ok(crate::challenge_store::PgChallengeStore::new(
                    store.clone(),
                    &config.challenge_key,
                    envelope,
                    passwords.clone(),
                ))
            })
            .transpose()?;
        let mut federation = None;
        let signing = if let Some(config) = signing {
            let custody = crate::custody::Custody::initialize(config)
                .await
                .map_err(|_| AdministrationError::Unavailable)?;
            let custody = Arc::new(custody);
            federation = Some(crate::provider_store::PgFederationStore::new(
                store.clone(),
                custody.clone(),
                config.provider_network().with_measurements(measurements),
                origin.clone(),
                config.ui_origin().map(str::to_owned),
                passwords.clone(),
            ));
            Some(crate::signing_store::PgSigningStore::new(
                store.clone(),
                custody,
                config.ui_origin().map(str::to_owned),
            ))
        } else {
            None
        };
        Ok(Arc::new(Self {
            ui_origin: delivery.map(|config| config.smtp.ui_origin.clone()),
            passkeys: None,
            deployment_id,
            vault_custody,
            federation,
            signing,
            challenges,
            store,
            passwords,
            trusted_proxies: config.trusted_proxies.clone(),
            public_origin: origin,
        }))
    }
}
/// Exact credential exchange input; unknown fields cannot inject a scope or authority.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordLogin {
    /// Email identifier normalized by product policy.
    pub identifier: String,
    /// Exact password bytes; never logged or included in Debug.
    #[schema(write_only=true,format=Password)]
    pub password: String,
}
/// Explicit one-time bearer delivery after transaction commit; no-store is mandatory.
#[derive(Serialize, ToSchema)]
pub struct SessionIssued {
    /// Opaque composite handle; selector alone grants no authority.
    pub access_token: String,
    /// HTTP authentication scheme.
    pub token_type: &'static str,
    /// Exclusive expiry in UTC.
    pub expires_at: String,
}
/// Safe own-profile representation, distinct from persisted account rows.
#[derive(Serialize, ToSchema)]
pub struct Profile {
    /// Public account identifier.
    pub id: Uuid,
    /// Human-readable display name.
    pub display_name: String,
    /// Own canonical identifier.
    pub identifier: String,
    /// Optimistic concurrency revision.
    pub revision: u64,
}
/// Name-only update cannot change identifiers, ownership or authority.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfile {
    /// Current entity revision.
    pub expected_revision: u64,
    /// Replacement display name.
    pub display_name: String,
}
/// Password change requires both a current session and current-password evidence.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordChange {
    /// Existing password, preserved byte-for-byte.
    #[schema(write_only=true,format=Password)]
    pub current_password: String,
    /// New password, at least twelve characters and at most the shared byte limit.
    #[schema(write_only=true,format=Password)]
    pub new_password: String,
}
/// Persisted session metadata without a verifier or raw bearer.
#[derive(Serialize, ToSchema)]
pub struct SessionSummary {
    /// Public selector.
    pub id: Uuid,
    /// Inclusive issuance second since Unix epoch.
    pub issued_at: i64,
    /// Exclusive expiry second since Unix epoch.
    pub expires_at: i64,
    /// Explicit revocation state.
    pub revoked: bool,
    /// Current mutation revision.
    pub revision: u64,
}
/// Bounded own-session page with keyset continuation.
#[derive(Serialize, ToSchema)]
pub struct SessionPage {
    /// At most the requested number of sessions.
    pub items: Vec<SessionSummary>,
    /// Last selector when another page may be available.
    pub next_cursor: Option<String>,
}
/// Current authenticated metadata without authorization grants.
#[derive(Serialize, ToSchema)]
pub struct CurrentSession {
    /// Current account ID.
    pub identity_id: Uuid,
    /// Current session selector.
    pub session_id: Uuid,
    /// Exclusive expiry in UTC.
    pub expires_at: String,
}
/// Authenticated or credential-bearing results must not be cached.
pub(crate) fn no_store<T: Serialize>(body: T) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}
/// Extracts exactly one bearer credential; ambient cookies never authenticate this API.
pub(crate) fn bearer(headers: &HeaderMap) -> Result<SessionToken, ApiError> {
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "unauthenticated"));
    }
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .map(|(_, token)| token)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthenticated"))?;
    SessionToken::new(value.to_string())
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "unauthenticated"))
}
/// Consistent public profile conversion outside the application layer.
fn profile_dto(value: customer_identity_application::account::AccountProfile) -> Profile {
    Profile {
        id: *value.identity.id().as_uuid(),
        display_name: value.display_name,
        identifier: value.identifier,
        revision: value.revision,
    }
}
/// A database-time snapshot keeps issuance on the persistence authority's clock.
/// The snapshot is taken before credential work, so processing only shortens validity.
struct DatabaseClock(jiff::Timestamp);
impl identity_core_application::ports::clock::Clock for DatabaseClock {
    fn now(&self) -> jiff::Timestamp {
        self.0
    }
}

/// Samples the same clock used by persisted session validity checks.
async fn database_clock(state: &BusinessState) -> Result<DatabaseClock, ApiError> {
    let seconds: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&state.store.pool)
            .await
            .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    Ok(DatabaseClock(
        jiff::Timestamp::from_second(seconds)
            .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?,
    ))
}

/// Shared login invocation with scope resolved by the route and source by socket trust.
async fn login(
    state: &BusinessState,
    scope: IdentityScope,
    peer: SocketAddr,
    headers: HeaderMap,
    input: PasswordLogin,
) -> Result<Response, ApiError> {
    if headers.get_all("x-forwarded-for").iter().count() > 1 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_forwarding"));
    }
    let forwarded = headers
        .get("x-forwarded-for")
        .map(|v| v.to_str())
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_forwarding"))?;
    let source = trusted_source(peer.ip(), forwarded, &state.trusted_proxies)?;
    let clock = database_clock(state).await?;
    let operation = AuthenticatePassword::new(
        PasswordPorts {
            credentials: &state.store,
            passwords: state.passwords.as_ref(),
            attempts: &state.store,
            tokens: &SecureSessionTokenFactory,
            sessions: &state.store,
            clock: &clock,
        },
        SessionLifetime::from_seconds(3600)
            .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?,
    );
    let invalid = || ApiError(StatusCode::BAD_REQUEST, "invalid_request");
    let result = operation
        .execute(AuthenticatePasswordCommand {
            scope,
            login: LoginIdentifier::new(input.identifier).map_err(|_| invalid())?,
            password: Password::new(input.password).map_err(|_| invalid())?,
            source: AttemptSource::new(source.to_string()).map_err(|_| invalid())?,
        })
        .await
        .map_err(|error| match error {
            AuthenticatePasswordError::RateLimited => {
                ApiError(StatusCode::TOO_MANY_REQUESTS, "rate_limited")
            }
            AuthenticatePasswordError::Unavailable => {
                ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
            }
            _ => ApiError(StatusCode::UNAUTHORIZED, "invalid_credentials"),
        })?;
    Ok(no_store(SessionIssued {
        access_token: format!(
            "{}.{}",
            result.principal().session_id().as_uuid(),
            result.token().expose_secret()
        ),
        token_type: "Bearer",
        expires_at: result.principal().expires_at().to_string(),
    }))
}
/// Administrator authentication is restricted to deployment-local management storage.
#[utoipa::path(post,path="/v1/admin/auth/login",request_body=PasswordLogin,responses((status=200,description="Operation completed",body=SessionIssued),(status=401,description="Invalid credentials",body=crate::transport::ErrorBody),(status=429,description="Attempt limit exceeded",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody)),tag="Administrator")]
pub(crate) async fn admin_login(
    State(state): State<Arc<BusinessState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<PasswordLogin>,
) -> Result<Response, ApiError> {
    login(&state, IdentityScope::Management, peer, headers, input).await
}
/// Customer authentication resolves its directory exclusively from the path.
#[utoipa::path(post,path="/v1/identity-directories/{identity_directory_id}/auth/login",params(("identity_directory_id"=Uuid,Path)),request_body=PasswordLogin,responses((status=200,description="Operation completed",body=SessionIssued),(status=401,description="Invalid credentials",body=crate::transport::ErrorBody),(status=429,description="Attempt limit exceeded",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody)),tag="Customer")]
pub(crate) async fn customer_login(
    State(state): State<Arc<BusinessState>>,
    Path(id): Path<Uuid>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<PasswordLogin>,
) -> Result<Response, ApiError> {
    login(
        &state,
        IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(id),
        },
        peer,
        headers,
        input,
    )
    .await
}
/// Installs the same own-account operations with trusted static or directory path scope.
pub fn router(state: Arc<BusinessState>) -> Router {
    Router::new()
        .route("/v1/admin/auth/login", post(admin_login))
        .route(
            "/v1/identity-directories/{identity_directory_id}/auth/login",
            post(customer_login),
        )
        .merge(crate::directory_http::router())
        .merge(crate::customer_http::router())
        .merge(crate::enrollment_http::router())
        .merge(crate::passkey_http::router())
        .merge(crate::passkey_policy::router())
        .merge(crate::group_http::router())
        .merge(crate::resource_http::router())
        .merge(crate::client_http::router())
        .merge(crate::role_http::router())
        .merge(crate::authority_http::router())
        .merge(crate::signing_http::router())
        .merge(crate::protocol_http::router())
        .merge(crate::interaction_http::router())
        .merge(crate::organization_http::router())
        .merge(crate::administrator_http::router())
        .merge(crate::provider_http::router())
        .merge(crate::connector_http::router())
        .merge(crate::provider_broker_http::router())
        .merge(crate::agent_http::router())
        .merge(crate::lifecycle_http::router())
        .merge(crate::agent_access_http::router())
        .merge(crate::delegation_history_http::router())
        .merge(crate::agent_action_http::router())
        .merge(crate::connection_http::router())
        .merge(crate::federation_http::router())
        .merge(crate::audit_http::router())
        .merge(crate::presentation_http::router())
        .merge(admin_account_routes())
        .merge(customer_account_routes())
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(state)
}

/// Invokes the profile use case and converts its safe projection.
async fn read_profile(
    state: &BusinessState,
    scope: IdentityScope,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    Ok(no_store(profile_dto(
        state.store.profile(scope, &bearer(&headers)?).await?,
    )))
}
/// Invokes a revision-checked profile mutation.
async fn edit_profile(
    state: &BusinessState,
    scope: IdentityScope,
    headers: HeaderMap,
    input: UpdateProfile,
) -> Result<Response, ApiError> {
    Ok(no_store(profile_dto(
        state
            .store
            .update_profile(
                scope,
                &bearer(&headers)?,
                input.expected_revision,
                input.display_name,
            )
            .await?,
    )))
}
/// Reauthenticates and replaces credentials through the application workflow.
async fn change_password(
    state: &BusinessState,
    scope: IdentityScope,
    headers: HeaderMap,
    input: PasswordChange,
) -> Result<Response, ApiError> {
    let invalid = || ApiError(StatusCode::BAD_REQUEST, "invalid_request");
    let current = Password::new(input.current_password).map_err(|_| invalid())?;
    let new = Password::new(input.new_password).map_err(|_| invalid())?;
    ChangePassword::new(&state.store, state.passwords.as_ref())
        .execute(scope, &bearer(&headers)?, &current, &new)
        .await?;
    Ok(no_store(crate::transport::Completed {
        status: "completed",
    }))
}
/// Returns current authenticated metadata only after the initial-rotation gate.
async fn current_session(
    state: &BusinessState,
    scope: IdentityScope,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = bearer(&headers)?;
    state.store.profile(scope, &token).await?;
    let clock = database_clock(state).await?;
    let session = ValidateSession::new(&state.store, &clock)
        .execute(scope, &token)
        .await
        .map_err(|error| match error {
            identity_core_application::session::error::ValidateSessionError::Unavailable => {
                ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
            }
            _ => ApiError(StatusCode::UNAUTHORIZED, "unauthenticated"),
        })?;
    Ok(no_store(CurrentSession {
        identity_id: *session.identity().id().as_uuid(),
        session_id: *session.session_id().as_uuid(),
        expires_at: session.expires_at().to_string(),
    }))
}
/// Decodes only a bounded UUID cursor and delegates owned-session pagination.
async fn list_sessions(
    state: &BusinessState,
    scope: IdentityScope,
    headers: HeaderMap,
    input: PageQuery,
) -> Result<Response, ApiError> {
    let (limit, cursor) = input.validate()?;
    let after = cursor
        .map(|v| Uuid::parse_str(&v).map(SessionId::from_uuid))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_pagination"))?;
    let rows = state
        .store
        .sessions(scope, &bearer(&headers)?, after, limit)
        .await?;
    let next_cursor = if rows.len() == limit as usize {
        rows.last().map(|row| row.id.as_uuid().to_string())
    } else {
        None
    };
    let items = rows
        .into_iter()
        .map(|r| SessionSummary {
            id: *r.id.as_uuid(),
            issued_at: r.issued_at,
            expires_at: r.expires_at,
            revoked: r.revoked,
            revision: r.revision,
        })
        .collect();
    Ok(no_store(SessionPage { items, next_cursor }))
}
/// Revocation resolves ownership inside the same transaction as the audit.
async fn revoke_session(
    state: &BusinessState,
    scope: IdentityScope,
    headers: HeaderMap,
    target: Option<Uuid>,
    revision: Option<u64>,
) -> Result<Response, ApiError> {
    state
        .store
        .revoke(
            scope,
            &bearer(&headers)?,
            target.map(SessionId::from_uuid),
            revision,
        )
        .await?;
    Ok(no_store(crate::transport::Completed {
        status: "completed",
    }))
}

/// Admin profile with trusted route scope.
#[utoipa::path(get,path="/v1/admin/me",responses((status=200,description="Operation completed",body=Profile),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_profile(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    read_profile(&state, IdentityScope::Management, headers).await
}

/// Admin update profile with trusted route scope.
#[utoipa::path(patch,path="/v1/admin/me",request_body=UpdateProfile,responses((status=200,description="Operation completed",body=Profile),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_update_profile(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateProfile>,
) -> Result<Response, ApiError> {
    edit_profile(&state, IdentityScope::Management, headers, input).await
}

/// Admin password with trusted route scope.
#[utoipa::path(post,path="/v1/admin/me/password",request_body=PasswordChange,responses((status=200,description="Completed",body=crate::transport::Completed),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_password(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<PasswordChange>,
) -> Result<Response, ApiError> {
    change_password(&state, IdentityScope::Management, headers, input).await
}

/// Admin session with trusted route scope.
#[utoipa::path(get,path="/v1/admin/me/session",responses((status=200,description="Operation completed",body=CurrentSession),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_session(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    current_session(&state, IdentityScope::Management, headers).await
}

/// Admin sessions with trusted route scope.
#[utoipa::path(get,path="/v1/admin/me/sessions",params(PageQuery),responses((status=200,description="Operation completed",body=SessionPage),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_sessions(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    list_sessions(&state, IdentityScope::Management, headers, input).await
}

/// Admin revoke with trusted route scope.
#[utoipa::path(delete,path="/v1/admin/me/sessions/{session_id}",params(("session_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Completed",body=crate::transport::Completed),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_revoke(
    State(state): State<Arc<BusinessState>>,
    Path(session_id): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    revoke_session(
        &state,
        IdentityScope::Management,
        headers,
        Some(session_id),
        Some(input.validate()?),
    )
    .await
}

/// Admin logout with trusted route scope.
#[utoipa::path(post,path="/v1/admin/me/logout",responses((status=200,description="Completed",body=crate::transport::Completed),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn admin_logout(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    revoke_session(&state, IdentityScope::Management, headers, None, None).await
}

/// Mounts admin account handlers on their explicit identity-plane routes.
fn admin_account_routes() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/admin/me",
            get(admin_profile).patch(admin_update_profile),
        )
        .route("/v1/admin/me/password", post(admin_password))
        .route("/v1/admin/me/session", get(admin_session))
        .route("/v1/admin/me/sessions", get(admin_sessions))
        .route("/v1/admin/me/sessions/{session_id}", delete(admin_revoke))
        .route("/v1/admin/me/logout", post(admin_logout))
}

/// Customer profile with trusted route scope.
#[utoipa::path(get,path="/v1/identity-directories/{identity_directory_id}/me",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Operation completed",body=Profile),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_profile(
    State(state): State<Arc<BusinessState>>,
    Path(directory_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    read_profile(
        &state,
        IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(directory_id),
        },
        headers,
    )
    .await
}

/// Customer update profile with trusted route scope.
#[utoipa::path(patch,path="/v1/identity-directories/{identity_directory_id}/me",params(("identity_directory_id"=Uuid,Path)),request_body=UpdateProfile,responses((status=200,description="Operation completed",body=Profile),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_update_profile(
    State(state): State<Arc<BusinessState>>,
    Path(directory_id): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<UpdateProfile>,
) -> Result<Response, ApiError> {
    edit_profile(
        &state,
        IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(directory_id),
        },
        headers,
        input,
    )
    .await
}

/// Customer password with trusted route scope.
#[utoipa::path(post,path="/v1/identity-directories/{identity_directory_id}/me/password",params(("identity_directory_id"=Uuid,Path)),request_body=PasswordChange,responses((status=200,description="Completed",body=crate::transport::Completed),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_password(
    State(state): State<Arc<BusinessState>>,
    Path(directory_id): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<PasswordChange>,
) -> Result<Response, ApiError> {
    change_password(
        &state,
        IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(directory_id),
        },
        headers,
        input,
    )
    .await
}

/// Customer session with trusted route scope.
#[utoipa::path(get,path="/v1/identity-directories/{identity_directory_id}/me/session",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Operation completed",body=CurrentSession),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_session(
    State(state): State<Arc<BusinessState>>,
    Path(directory_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    current_session(
        &state,
        IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(directory_id),
        },
        headers,
    )
    .await
}

/// Customer sessions with trusted route scope.
#[utoipa::path(get,path="/v1/identity-directories/{identity_directory_id}/me/sessions",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Operation completed",body=SessionPage),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_sessions(
    State(state): State<Arc<BusinessState>>,
    Path(directory_id): Path<Uuid>,
    headers: HeaderMap,
    Query(input): Query<PageQuery>,
) -> Result<Response, ApiError> {
    list_sessions(
        &state,
        IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(directory_id),
        },
        headers,
        input,
    )
    .await
}

/// Customer revoke with trusted route scope.
#[utoipa::path(delete,path="/v1/identity-directories/{identity_directory_id}/me/sessions/{session_id}",params(("identity_directory_id"=Uuid,Path),("session_id"=Uuid,Path)),request_body=ExpectedRevision,responses((status=200,description="Completed",body=crate::transport::Completed),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody),(status=413,description="Request body too large",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_revoke(
    State(state): State<Arc<BusinessState>>,
    Path((directory_id, session_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<ExpectedRevision>,
) -> Result<Response, ApiError> {
    revoke_session(
        &state,
        IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(directory_id),
        },
        headers,
        Some(session_id),
        Some(input.validate()?),
    )
    .await
}

/// Customer logout with trusted route scope.
#[utoipa::path(post,path="/v1/identity-directories/{identity_directory_id}/me/logout",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Completed",body=crate::transport::Completed),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Initial credential rotation required",body=crate::transport::ErrorBody),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer_logout(
    State(state): State<Arc<BusinessState>>,
    Path(directory_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    revoke_session(
        &state,
        IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(directory_id),
        },
        headers,
        None,
        None,
    )
    .await
}

/// Mounts customer account handlers on their explicit identity-plane routes.
fn customer_account_routes() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/identity-directories/{identity_directory_id}/me",
            get(customer_profile).patch(customer_update_profile),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/password",
            post(customer_password),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/session",
            get(customer_session),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/sessions",
            get(customer_sessions),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/sessions/{session_id}",
            delete(customer_revoke),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/logout",
            post(customer_logout),
        )
}

use crate::transport::{SafePath as Path, SafeQuery as Query};
