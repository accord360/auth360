//! Platform-owned OIDC transactions using shared cryptographic mechanisms.
//! Transport adapters must authenticate the BFF before calling these operations.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use identity_core_adapters::{envelope::LocalSecretEnvelope, opaque_token::HmacTokenProtector};
use identity_core_application::{
    ports::{
        envelope::{EnvelopeContext, SecretEnvelope},
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    },
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

/// Safe authentication result categories, without upstream bodies or credentials.
#[derive(Debug)]
pub enum Error {
    /// Expired, consumed, mismatched or invalid authentication evidence.
    Unauthorized,
    /// Outstanding browser transactions have reached the bounded admission cap.
    RateLimited,
    /// Provider or persistence is unavailable; no authority is granted.
    Unavailable,
}

/// Fixed trusted relying-party configuration; never accepted from request input.
pub struct OidcConfig {
    /// Canonical public issuer.
    pub issuer: String,
    /// Trusted internal API origin for the same dedicated deployment.
    pub internal_origin: String,
    /// Confidential code-only client ID.
    pub client_id: String,
    /// Confidential client credential.
    pub client_secret: String,
    /// Exactly registered BFF callback.
    pub redirect_uri: String,
}

/// OIDC and secret-storage adapter with independent platform keys.
pub struct Authentication {
    pool: PgPool,
    config: OidcConfig,
    hosted_origin: Option<String>,
    http: reqwest::Client,
    protector: HmacTokenProtector,
    envelope: LocalSecretEnvelope,
    installation: Uuid,
}

#[derive(Serialize, Deserialize)]
struct LoginPayload {
    verifier: String,
    nonce: String,
}
#[derive(Serialize, Deserialize)]
struct Tokens {
    access_token: String,
    refresh_token: String,
    subject: String,
    email: Option<String>,
    email_verified: bool,
    access_expires_at: i64,
}
#[derive(Deserialize, utoipa::ToSchema)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    id_token: String,
    token_type: String,
    expires_in: u64,
}
/// One-time BFF response; none of these values may enter hydrated state or logs.
#[derive(Serialize, utoipa::ToSchema)]
pub struct LoginStart {
    /// Public authorization URL carrying the one-use state and PKCE challenge.
    pub authorization_url: String,
    /// Browser-only HttpOnly transaction binding.
    pub binding: String,
}
/// One-time opaque platform cookie handoff to the BFF.
#[derive(Serialize, utoipa::ToSchema)]
pub struct LoginComplete {
    /// Opaque local session; upstream tokens remain encrypted server-side.
    pub session: String,
    /// Local allowlisted destination.
    pub return_path: String,
}

impl Authentication {
    /// Validate fixed URLs and create a bounded HTTP client without redirects.
    pub fn new(
        pool: PgPool,
        config: OidcConfig,
        installation: Uuid,
        verifier_key: &[u8; 32],
        encryption_key: &[u8; 32],
    ) -> Result<Self, Error> {
        let issuer = url::Url::parse(&config.issuer).map_err(|_| Error::Unavailable)?;
        let internal = url::Url::parse(&config.internal_origin).map_err(|_| Error::Unavailable)?;
        let callback = url::Url::parse(&config.redirect_uri).map_err(|_| Error::Unavailable)?;
        for url in [&issuer, &callback] {
            let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1"));
            if url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || !(url.scheme() == "https" || (local && url.scheme() == "http"))
            {
                return Err(Error::Unavailable);
            }
        }
        // Plain HTTP is allowed only for explicitly named in-cluster/local
        // transports. It never weakens public issuer/callback validation.
        let internal_http = matches!(
            internal.host_str(),
            Some("localhost" | "127.0.0.1" | "platform-auth-api" | "auth360-login-api")
        );
        if internal.host_str().is_none()
            || !internal.username().is_empty()
            || internal.password().is_some()
            || internal.query().is_some()
            || internal.fragment().is_some()
            || !(internal.scheme() == "https" || (internal_http && internal.scheme() == "http"))
            || internal.path() != "/"
            || issuer.path().ends_with('/')
            || config.client_id.is_empty()
            || config.client_secret.is_empty()
            || verifier_key == encryption_key
            || installation.is_nil()
        {
            return Err(Error::Unavailable);
        }
        Ok(Self {
            pool,
            config,
            installation,
            protector: HmacTokenProtector::new(verifier_key),
            envelope: LocalSecretEnvelope::new(encryption_key).map_err(|_| Error::Unavailable)?,
            hosted_origin: None,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|_| Error::Unavailable)?,
        })
    }
    /// Install an operator-supplied rotation ring; no implicit key generation.
    pub fn set_encryption_keys(&mut self, keys: &[[u8; 32]]) -> Result<(), Error> {
        self.envelope = LocalSecretEnvelope::with_keys(keys).map_err(|_| Error::Unavailable)?;
        Ok(())
    }
    fn context(&self, purpose: TokenPurpose) -> TokenContext {
        TokenContext {
            scope: IdentityScope::Management,
            subject: IdentityId::from_uuid(self.installation),
            purpose,
        }
    }
    fn envelope_context(&self, id: Uuid, purpose: TokenPurpose) -> EnvelopeContext {
        EnvelopeContext {
            token: self.context(purpose),
            record: IdentityId::from_uuid(id),
        }
    }
    fn random(&self) -> Result<SessionToken, Error> {
        self.protector.generate().map_err(|_| Error::Unavailable)
    }
    fn endpoint(&self, suffix: &str) -> Result<String, Error> {
        let issuer = url::Url::parse(&self.config.issuer).map_err(|_| Error::Unavailable)?;
        Ok(format!(
            "{}{}{suffix}",
            self.config.internal_origin.trim_end_matches('/'),
            issuer.path()
        ))
    }
    pub(crate) fn set_hosted_origin(&mut self, origin: String) -> Result<(), Error> {
        let url = url::Url::parse(&origin).map_err(|_| Error::Unavailable)?;
        if url.scheme() != "https" || url.origin().ascii_serialization() != origin {
            return Err(Error::Unavailable);
        }
        self.hosted_origin = Some(origin);
        Ok(())
    }

    // Keep the public issuer for token validation. Only the initial request
    // travels internally, without browser headers or client credentials.
    async fn browser_destination(&self, authorization: url::Url) -> Result<String, Error> {
        let Some(origin) = &self.hosted_origin else {
            return Ok(authorization.into());
        };
        let mut internal =
            url::Url::parse(&self.endpoint("/oauth/authorize")?).map_err(|_| Error::Unavailable)?;
        internal.set_query(authorization.query());
        let response = self
            .http
            .get(internal)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        if response.status() != reqwest::StatusCode::SEE_OTHER {
            return Err(Error::Unavailable);
        }
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|h| h.to_str().ok())
            .ok_or(Error::Unavailable)?;
        let directory = authorization
            .path()
            .strip_prefix("/directories/")
            .and_then(|p| p.strip_suffix("/oauth/authorize"))
            .ok_or(Error::Unavailable)?;
        Self::hosted_destination(location, origin, directory)
    }

    fn hosted_destination(location: &str, origin: &str, directory: &str) -> Result<String, Error> {
        let url = url::Url::parse(location).map_err(|_| Error::Unavailable)?;
        if url.origin().ascii_serialization() != origin
            || url.path() != "/authorize"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::Unavailable);
        }
        let mut params = url.query_pairs().collect::<Vec<_>>();
        params.sort_unstable();
        if !matches!(params.as_slice(), [(a,id),(b,handle),(c,prompt)]
            if a == "identity_directory_id" && id == directory && b == "interaction"
            && handle.len() <= 1024 && handle.split('.').count() == 3
            && handle.split('.').all(|part| !part.is_empty())
            && c == "prompt" && prompt == "login")
        {
            return Err(Error::Unavailable);
        }
        Ok(url.into())
    }
    async fn json(&self, mut response: reqwest::Response) -> Result<serde_json::Value, Error> {
        if !response.status().is_success() {
            return Err(if response.status().is_server_error() {
                Error::Unavailable
            } else {
                Error::Unauthorized
            });
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
            if body.len() + chunk.len() > 65536 {
                return Err(Error::Unavailable);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| Error::Unavailable)
    }
    /// Begin a ten-minute browser-bound code/PKCE transaction.
    pub async fn start(&self, return_path: &str) -> Result<LoginStart, Error> {
        if !["/", "/workspaces"].contains(&return_path) {
            return Err(Error::Unauthorized);
        }
        let id = Uuid::new_v4();
        let state = self.random()?;
        let binding = self.random()?;
        let verifier = self.random()?;
        let nonce = self.random()?;
        let payload = LoginPayload {
            verifier: verifier.expose_secret().into(),
            nonce: nonce.expose_secret().into(),
        };
        let protected = self
            .envelope
            .seal(
                self.envelope_context(id, TokenPurpose::ExternalState),
                &serde_json::to_vec(&payload).map_err(|_| Error::Unavailable)?,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        // Login admission must not share the worker's lifetime maintenance lock.
        sqlx::query("SELECT pg_advisory_xact_lock(36032003)")
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        let outstanding: i64 =
            sqlx::query_scalar("SELECT count(*) FROM platform_login_transactions")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        if outstanding >= 1000 {
            return Err(Error::RateLimited);
        }
        sqlx::query("INSERT INTO platform_login_transactions(id,state_verifier,binding_verifier,protected_payload,return_path,expires_at) VALUES($1,$2,$3,$4,$5,now()+interval '10 minutes')")
            .bind(id).bind(self.protector.derive(self.context(TokenPurpose::ExternalState), &state).expose_bytes().as_slice())
            .bind(self.protector.derive(self.context(TokenPurpose::InteractionCsrf), &binding).expose_bytes().as_slice())
            .bind(protected).bind(return_path).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let mut authorization = url::Url::parse(&format!("{}/oauth/authorize", self.config.issuer))
            .map_err(|_| Error::Unavailable)?;
        authorization.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("prompt", "login"),
            ("client_id", &self.config.client_id),
            ("redirect_uri", &self.config.redirect_uri),
            ("scope", "openid profile email"),
            ("state", &format!("{id}.{}", state.expose_secret())),
            ("nonce", nonce.expose_secret()),
            ("code_challenge_method", "S256"),
            (
                "code_challenge",
                &B64.encode(Sha256::digest(verifier.expose_secret().as_bytes())),
            ),
        ]);
        let authorization_url = match self.browser_destination(authorization).await {
            Ok(url) => url,
            Err(error) => {
                // A failed upstream must not exhaust pending login capacity.
                sqlx::query("DELETE FROM platform_login_transactions WHERE id=$1")
                    .bind(id)
                    .execute(&self.pool)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                return Err(error);
            }
        };
        Ok(LoginStart {
            authorization_url,
            binding: binding.expose_secret().into(),
        })
    }
    /// Consume the transaction before network exchange; an ambiguous exchange
    /// requires a new login and cannot replay a code or a consumed transaction.
    pub async fn complete(
        &self,
        state: &str,
        binding: &str,
        code: &str,
    ) -> Result<LoginComplete, Error> {
        if code.is_empty() || code.len() > 4096 {
            return Err(Error::Unauthorized);
        }
        let (selector, secret) = state.split_once('.').ok_or(Error::Unauthorized)?;
        let id = Uuid::parse_str(selector).map_err(|_| Error::Unauthorized)?;
        let secret = SessionToken::new(secret.into()).map_err(|_| Error::Unauthorized)?;
        let binding = SessionToken::new(binding.into()).map_err(|_| Error::Unauthorized)?;
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        type LoginRow = (Vec<u8>, Vec<u8>, Vec<u8>, String);
        let row: Option<LoginRow> = sqlx::query_as("SELECT state_verifier,binding_verifier,protected_payload,return_path FROM platform_login_transactions WHERE id=$1 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE")
            .bind(id).fetch_optional(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        let (state_verifier, binding_verifier, payload, return_path) =
            row.ok_or(Error::Unauthorized)?;
        for (purpose, token, bytes) in [
            (TokenPurpose::ExternalState, &secret, state_verifier),
            (TokenPurpose::InteractionCsrf, &binding, binding_verifier),
        ] {
            let verifier =
                TokenVerifier::from_bytes(bytes.try_into().map_err(|_| Error::Unavailable)?);
            if !self
                .protector
                .verify(self.context(purpose), token, &verifier)
            {
                return Err(Error::Unauthorized);
            }
        }
        let payload: LoginPayload = serde_json::from_slice(
            &self
                .envelope
                .open(
                    self.envelope_context(id, TokenPurpose::ExternalState),
                    &payload,
                )
                .await
                .map_err(|_| Error::Unavailable)?,
        )
        .map_err(|_| Error::Unavailable)?;
        sqlx::query("UPDATE platform_login_transactions SET consumed_at=now(),protected_payload=''::bytea WHERE id=$1").bind(id).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let response = self
            .http
            .post(self.endpoint("/oauth/token")?)
            .basic_auth(&self.config.client_id, Some(&self.config.client_secret))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &self.config.redirect_uri),
                ("code_verifier", &payload.verifier),
            ])
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        let tokens: TokenResponse =
            serde_json::from_value(self.json(response).await?).map_err(|_| Error::Unauthorized)?;
        if !tokens.token_type.eq_ignore_ascii_case("bearer") {
            return Err(Error::Unauthorized);
        }
        let jwks = self
            .json(
                self.http
                    .get(self.endpoint("/jwks")?)
                    .send()
                    .await
                    .map_err(|_| Error::Unavailable)?,
            )
            .await?;
        let claims = identity_core_adapters::provider_token::validate(
            &tokens.id_token,
            &jwks,
            &self.config.issuer,
            &self.config.client_id,
            &payload.nonce,
        )
        .map_err(|_| Error::Unauthorized)?;
        // This dedicated code-only client never enrolls machine subjects, and the
        // configured verified-directory policy requires a verified email.
        if claims.email_verified != Some(true) || claims.email.is_none() {
            return Err(Error::Unauthorized);
        }
        let session_id = Uuid::new_v4();
        let secret = self.random()?;
        let protected = self
            .envelope
            .seal(
                self.envelope_context(session_id, TokenPurpose::ProviderSecret),
                &serde_json::to_vec(&Tokens {
                    access_token: tokens.access_token,
                    refresh_token: tokens.refresh_token,
                    subject: claims.sub.clone(),
                    email: claims.email,
                    email_verified: true,
                    access_expires_at: chrono::Utc::now().timestamp()
                        + i64::try_from(tokens.expires_in.min(86400))
                            .map_err(|_| Error::Unauthorized)?,
                })
                .map_err(|_| Error::Unavailable)?,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        let enrolled = crate::enrollment::enroll_in_transaction(&mut tx, &claims.iss, &claims.sub)
            .await
            .map_err(|_| Error::Unavailable)?;
        if let Some(name) = claims
            .name
            .filter(|value| !value.trim().is_empty() && value.chars().count() <= 200)
        {
            sqlx::query(
                "UPDATE platform_principals SET display_name=$2,updated_at=now() WHERE id=$1",
            )
            .bind(enrolled.principal_id)
            .bind(name.trim())
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        }
        sqlx::query("INSERT INTO platform_sessions(id,principal_id,verifier,protected_tokens,absolute_expires_at) VALUES($1,$2,$3,$4,now()+interval '8 hours')")
            .bind(session_id).bind(enrolled.principal_id).bind(self.protector.derive(self.context(TokenPurpose::Session),&secret).expose_bytes().as_slice()).bind(protected).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(LoginComplete {
            session: format!("{session_id}.{}", secret.expose_secret()),
            return_path,
        })
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
struct RefreshedTokens {
    access_token: String,
    refresh_token: String,
    token_type: String,
    expires_in: u64,
}
/// Current human identity, available only after online upstream validation.
pub struct AuthenticatedPrincipal {
    /// Local principal, never an upstream email match.
    pub id: Uuid,
    /// Verified recipient evidence for invitation acceptance only.
    pub verified_email: Option<String>,
}
impl Authentication {
    fn parse_session(&self, handle: &str) -> Result<(Uuid, SessionToken), Error> {
        let (id, secret) = handle.split_once('.').ok_or(Error::Unauthorized)?;
        Ok((
            Uuid::parse_str(id).map_err(|_| Error::Unauthorized)?,
            SessionToken::new(secret.into()).map_err(|_| Error::Unauthorized)?,
        ))
    }
    async fn open_tokens(&self, id: Uuid, encrypted: &[u8]) -> Result<Tokens, Error> {
        serde_json::from_slice(
            &self
                .envelope
                .open(
                    self.envelope_context(id, TokenPurpose::ProviderSecret),
                    encrypted,
                )
                .await
                .map_err(|_| Error::Unavailable)?,
        )
        .map_err(|_| Error::Unavailable)
    }
    async fn active(&self, tokens: &Tokens) -> Result<bool, Error> {
        let response = self
            .http
            .post(self.endpoint("/oauth/introspect")?)
            .basic_auth(&self.config.client_id, Some(&self.config.client_secret))
            .form(&[
                ("token", tokens.access_token.as_str()),
                ("token_type_hint", "access_token"),
            ])
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        let body = self.json(response).await?;
        Ok(body["active"].as_bool() == Some(true)
            && body["iss"].as_str() == Some(&self.config.issuer)
            && body["sub"].as_str() == Some(&tokens.subject)
            && body["client_id"].as_str() == Some(&self.config.client_id)
            && body["scope"]
                .as_str()
                .is_some_and(|scope| scope.split_whitespace().any(|s| s == "openid")))
    }
    async fn invalidate(&self, id: Uuid) -> Result<(), Error> {
        sqlx::query("UPDATE platform_sessions SET revoked_at=coalesce(revoked_at,now()),refresh_state='reauthenticate',refresh_started_at=NULL WHERE id=$1")
            .bind(id).execute(&self.pool).await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
    /// Bounded cleanup, safe to run concurrently on multiple API replicas.
    /// Revocation commits locally before provider contact; encrypted cleanup
    /// material is erased after success or a bounded 24-hour retention period.
    pub async fn cleanup(&self) -> Result<(), Error> {
        sqlx::query("UPDATE platform_sessions SET revoked_at=coalesce(revoked_at,now()),refresh_state='reauthenticate',refresh_started_at=NULL WHERE revoked_at IS NULL AND (absolute_expires_at<=now() OR last_seen_at<=now()-interval '30 minutes' OR principal_id IN (SELECT id FROM platform_principals WHERE NOT enabled) OR (refresh_state='refreshing' AND refresh_started_at<now()-interval '30 seconds'))").execute(&self.pool).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("DELETE FROM platform_login_transactions WHERE expires_at<=now() OR consumed_at IS NOT NULL").execute(&self.pool).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE platform_deployment_secrets SET protected_handoff=NULL WHERE handoff_expires_at<=now() AND protected_handoff IS NOT NULL").execute(&self.pool).await.map_err(|_|Error::Unavailable)?;
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        let rows:Vec<(Uuid,Vec<u8>,bool)>=sqlx::query_as("SELECT id,protected_tokens,revoked_at<now()-interval '24 hours' FROM platform_sessions WHERE revoked_at IS NOT NULL AND octet_length(protected_tokens)>0 ORDER BY revoked_at,id LIMIT 10 FOR UPDATE SKIP LOCKED").fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        for (id, encrypted, expired) in rows {
            let cleaned = if expired {
                true
            } else if let Ok(tokens) = self.open_tokens(id, &encrypted).await {
                self.http
                    .post(self.endpoint("/oauth/revoke")?)
                    .basic_auth(&self.config.client_id, Some(&self.config.client_secret))
                    .form(&[
                        ("token", tokens.refresh_token.as_str()),
                        ("token_type_hint", "refresh_token"),
                    ])
                    .send()
                    .await
                    .is_ok_and(|response| response.status().is_success())
            } else {
                false
            };
            if cleaned {
                sqlx::query("UPDATE platform_sessions SET protected_tokens=''::bytea WHERE id=$1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| Error::Unavailable)?;
            }
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        sqlx::query("DELETE FROM platform_sessions WHERE revoked_at<now()-interval '24 hours' AND octet_length(protected_tokens)=0").execute(&self.pool).await.map_err(|_|Error::Unavailable)?;
        Ok(())
    }
    /// Validate every protected request online; no positive revocation cache.
    /// A durable refresh marker prevents replay after an ambiguous worker crash.
    pub async fn authenticate(&self, handle: &str) -> Result<AuthenticatedPrincipal, Error> {
        let (id, secret) = self.parse_session(handle)?;
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        type SessionRow = (Uuid, Vec<u8>, Vec<u8>, String, bool);
        let row: Option<SessionRow> = sqlx::query_as("SELECT s.principal_id,s.verifier,s.protected_tokens,s.refresh_state,coalesce(s.refresh_started_at < now()-interval '30 seconds',false) FROM platform_sessions s JOIN platform_principals p ON p.id=s.principal_id WHERE s.id=$1 AND s.revoked_at IS NULL AND s.absolute_expires_at>now() AND s.last_seen_at>now()-interval '30 minutes' AND p.enabled FOR UPDATE OF s")
            .bind(id).fetch_optional(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        let (principal, verifier, encrypted, state, stale) = row.ok_or(Error::Unauthorized)?;
        if !self.protector.verify(
            self.context(TokenPurpose::Session),
            &secret,
            &TokenVerifier::from_bytes(verifier.try_into().map_err(|_| Error::Unavailable)?),
        ) {
            return Err(Error::Unauthorized);
        }
        if state == "refreshing" {
            tx.rollback().await.map_err(|_| Error::Unavailable)?;
            if stale {
                self.invalidate(id).await?;
                return Err(Error::Unauthorized);
            }
            return Err(Error::Unavailable);
        }
        if state != "idle" {
            return Err(Error::Unauthorized);
        }
        let mut tokens = self.open_tokens(id, &encrypted).await?;
        if tokens.access_expires_at <= chrono::Utc::now().timestamp() + 10 {
            sqlx::query("UPDATE platform_sessions SET refresh_state='refreshing',refresh_started_at=now() WHERE id=$1").bind(id).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            let result = async {
                let response = self.http.post(self.endpoint("/oauth/token")?).basic_auth(&self.config.client_id,Some(&self.config.client_secret)).form(&[("grant_type","refresh_token"),("refresh_token",tokens.refresh_token.as_str())]).send().await.map_err(|_| Error::Unavailable)?;
                let refreshed: RefreshedTokens = serde_json::from_value(self.json(response).await?).map_err(|_| Error::Unauthorized)?;
                if !refreshed.token_type.eq_ignore_ascii_case("bearer") || refreshed.expires_in==0 { return Err(Error::Unauthorized); }
                tokens.access_token=refreshed.access_token;
                tokens.refresh_token=refreshed.refresh_token;
                tokens.access_expires_at=chrono::Utc::now().timestamp()+i64::try_from(refreshed.expires_in.min(86400)).map_err(|_| Error::Unauthorized)?;
                if !self.active(&tokens).await? { return Err(Error::Unauthorized); }
                let encrypted=self.envelope.seal(self.envelope_context(id,TokenPurpose::ProviderSecret),&serde_json::to_vec(&tokens).map_err(|_| Error::Unavailable)?).await.map_err(|_| Error::Unavailable)?;
                let changed=sqlx::query("UPDATE platform_sessions SET protected_tokens=$2,refresh_state='idle',refresh_started_at=NULL,last_seen_at=now() WHERE id=$1 AND revoked_at IS NULL AND refresh_state='refreshing' AND absolute_expires_at>now()")
                    .bind(id).bind(encrypted).execute(&self.pool).await.map_err(|_| Error::Unavailable)?.rows_affected();
                if changed!=1 { return Err(Error::Unauthorized); }
                Ok(())
            }.await;
            if let Err(error) = result {
                self.invalidate(id).await?;
                return Err(error);
            }
        } else {
            // Hold the row lock across introspection to serialize logout and refresh.
            if !self.active(&tokens).await? {
                tx.rollback().await.map_err(|_| Error::Unavailable)?;
                self.invalidate(id).await?;
                return Err(Error::Unauthorized);
            }
            sqlx::query("UPDATE platform_sessions SET last_seen_at=now() WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
            tx.commit().await.map_err(|_| Error::Unavailable)?;
        }
        Ok(AuthenticatedPrincipal {
            id: principal,
            verified_email: if tokens.email_verified {
                tokens.email
            } else {
                None
            },
        })
    }
    /// Invalidate local authority first. Upstream failure cannot resurrect it.
    pub async fn logout(&self, handle: &str) -> Result<(), Error> {
        let (id, secret) = self.parse_session(handle)?;
        let row: Option<(Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT verifier,protected_tokens FROM platform_sessions WHERE id=$1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| Error::Unavailable)?;
        let Some((verifier, encrypted)) = row else {
            return Ok(());
        };
        if !self.protector.verify(
            self.context(TokenPurpose::Session),
            &secret,
            &TokenVerifier::from_bytes(verifier.try_into().map_err(|_| Error::Unavailable)?),
        ) {
            return Err(Error::Unauthorized);
        }
        self.invalidate(id).await?;
        if let Ok(tokens) = self.open_tokens(id, &encrypted).await {
            // The session record retains encrypted cleanup material for a later
            // bounded cleanup worker when this best-effort request fails.
            let _ = self
                .http
                .post(self.endpoint("/oauth/revoke")?)
                .basic_auth(&self.config.client_id, Some(&self.config.client_secret))
                .form(&[
                    ("token", tokens.refresh_token.as_str()),
                    ("token_type_hint", "refresh_token"),
                ])
                .send()
                .await;
        }
        Ok(())
    }
}

impl Authentication {
    /// Invitation recipient evidence comes from current UserInfo, never a stale
    /// email claim copied at initial login or a caller-supplied address.
    pub async fn recipient(&self, handle: &str) -> Result<AuthenticatedPrincipal, Error> {
        let mut principal = self.authenticate(handle).await?;
        let (id, _) = self.parse_session(handle)?;
        let encrypted: Vec<u8> = sqlx::query_scalar(
            "SELECT protected_tokens FROM platform_sessions WHERE id=$1 AND revoked_at IS NULL",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| Error::Unauthorized)?;
        let tokens = self.open_tokens(id, &encrypted).await?;
        let response = self
            .http
            .get(self.endpoint("/oidc/userinfo")?)
            .bearer_auth(&tokens.access_token)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        let claims = self.json(response).await?;
        if claims["sub"].as_str() != Some(&tokens.subject)
            || claims["email_verified"].as_bool() != Some(true)
        {
            return Err(Error::Unauthorized);
        }
        principal.verified_email = claims["email"].as_str().map(str::to_owned);
        Ok(principal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn internal_authorization_returns_only_the_hosted_handoff() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let internal_origin = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().route("/directories/dir/oauth/authorize",
            axum::routing::get(|uri: axum::http::Uri| async move {
                match uri.query() {
                    Some("state=test&code_challenge=a%2Bb") => axum::response::Redirect::to(
                        "https://auth.example.test/authorize?identity_directory_id=dir&interaction=a.b.c&prompt=login"),
                    _ => axum::response::Redirect::to("https://untrusted.example.test/authorize"),
                }
            }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/fixture")
            .unwrap();
        let mut auth = Authentication::new(
            pool,
            OidcConfig {
                issuer: "https://issuer.example.test/directories/dir".into(),
                internal_origin,
                client_id: "fixture".into(),
                client_secret: "fixture".into(),
                redirect_uri: "https://platform.example.test/auth/callback".into(),
            },
            Uuid::new_v4(),
            &[1; 32],
            &[2; 32],
        )
        .unwrap();
        let mut url = url::Url::parse("https://issuer.example.test/directories/dir/oauth/authorize?state=test&code_challenge=a%2Bb").unwrap();
        assert_eq!(
            auth.browser_destination(url.clone()).await.unwrap(),
            url.as_str()
        );
        assert!(
            auth.set_hosted_origin("http://auth.example.test".into())
                .is_err()
        );
        auth.set_hosted_origin("https://auth.example.test".into())
            .unwrap();
        assert_eq!(
            auth.browser_destination(url.clone()).await.unwrap(),
            "https://auth.example.test/authorize?identity_directory_id=dir&interaction=a.b.c&prompt=login"
        );
        url.set_query(None);
        assert!(auth.browser_destination(url).await.is_err());
        server.abort();
    }

    #[test]
    fn hosted_destination_is_bound_to_origin_directory_and_login() {
        let origin = "https://auth.example.test";
        let valid =
            format!("{origin}/authorize?identity_directory_id=dir&interaction=a.b.c&prompt=login");
        let check = |value: &str| Authentication::hosted_destination(value, origin, "dir");
        assert_eq!(check(&valid).unwrap(), valid);
        for bad in [
            valid.replace("https:", "http:"),
            valid.replace(".test", ".test.evil"),
            valid.replace("auth.", "user@auth."),
            valid.replace("/authorize", "/other"),
            valid.replace("=dir", "=other"),
            valid.replace("a.b.c", ""),
            valid.replace("login", "none"),
            format!("{valid}&prompt=login"),
            format!("{valid}#extra"),
        ] {
            assert!(check(&bad).is_err());
        }
    }

    #[tokio::test]
    async fn production_internal_transport_does_not_relax_public_origins() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://fixture:fixture@localhost/fixture")
            .unwrap();
        let config = |internal: &str| OidcConfig {
            issuer: "https://auth360-login-api.example.test/directories/fixture".into(),
            internal_origin: internal.into(),
            client_id: "fixture-client".into(),
            client_secret: "fixture-client-secret".into(),
            redirect_uri: "https://auth360.example.test/auth/callback".into(),
        };
        for internal in [
            "http://auth360-login-api:3002",
            "http://platform-auth-api:3002",
            "https://internal.example.test",
        ] {
            assert!(
                Authentication::new(
                    pool.clone(),
                    config(internal),
                    Uuid::new_v4(),
                    &[1; 32],
                    &[2; 32]
                )
                .is_ok()
            );
        }
        for internal in [
            "http://untrusted.example.test",
            "http://user:password@auth360-login-api:3002",
            "http://auth360-login-api:3002/path",
            "http://auth360-login-api:3002?query",
            "http://auth360-login-api:3002#fragment",
        ] {
            assert!(
                Authentication::new(
                    pool.clone(),
                    config(internal),
                    Uuid::new_v4(),
                    &[1; 32],
                    &[2; 32]
                )
                .is_err()
            );
        }
        let mut public_http = config("http://auth360-login-api:3002");
        public_http.issuer = "http://auth360-login-api/directories/fixture".into();
        assert!(
            Authentication::new(pool, public_http, Uuid::new_v4(), &[1; 32], &[2; 32]).is_err()
        );
    }
}
