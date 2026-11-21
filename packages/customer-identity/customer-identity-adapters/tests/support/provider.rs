//! Independent ES256 OIDC provider fixture with actual HTTP discovery, code exchange and JWKS.
use axum::{
    Json, Router,
    extract::{Form, Query, State},
    response::Redirect,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::KeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
/// Independently signed provider state.
struct ProviderState {
    /// Exact local issuer origin.
    origin: String,
    /// Independent signing key never shared with the customer service.
    key: ring::signature::EcdsaKeyPair,
    /// One-use upstream codes.
    codes: Mutex<HashMap<String, Authorization>>,
    /// Test-selected stable upstream subject.
    subject: Mutex<String>,
    /// Test-selected email used only in verified claims.
    email: Mutex<String>,
    /// Optional nonce corruption for negative validation.
    bad_nonce: Mutex<bool>,
    /// Optional signed authentication age for fresh-proof negative cases.
    auth_age: Mutex<Option<i64>>,
}
/// Running controlled HTTP provider with explicit cleanup.
pub struct ProviderFixture {
    /// Exact allowed loopback origin.
    pub origin: String,
    /// Private fixture state for negative scenarios.
    state: Arc<ProviderState>,
    /// Server task stopped on drop.
    task: tokio::task::JoinHandle<()>,
}
impl ProviderFixture {
    /// Starts independently signed OIDC endpoints on a fresh loopback port.
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let random = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &random,
        )
        .unwrap();
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &random,
        )
        .unwrap();
        let state = Arc::new(ProviderState {
            origin: origin.clone(),
            key,
            codes: Mutex::new(HashMap::new()),
            subject: Mutex::new("upstream-subject".into()),
            email: Mutex::new("external@example.test".into()),
            bad_nonce: Mutex::new(false),
            auth_age: Mutex::new(Some(0)),
        });
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/jwks", get(jwks))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            origin,
            state,
            task,
        }
    }
    /// Selects another upstream subject without changing email, exercising collision protection.
    pub fn subject(&self, value: &str) {
        *self.state.subject.lock().unwrap() = value.into();
    }
    /// Makes the next ID token fail nonce validation without changing its valid signature.
    pub fn bad_nonce(&self, value: bool) {
        *self.state.bad_nonce.lock().unwrap() = value;
    }
    /// Selects signed authentication age; None omits the required fresh-proof claim.
    pub fn auth_age(&self, age: Option<i64>) {
        *self.state.auth_age.lock().unwrap() = age;
    }
    /// Executes the provider's browser endpoint and returns its registered callback URL.
    pub async fn authorize(&self, url: &str) -> url::Url {
        let response = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(url)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 303);
        url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap()
    }
}
impl Drop for ProviderFixture {
    /// Stops only this fixture's ephemeral listener.
    fn drop(&mut self) {
        self.task.abort();
    }
}
/// Supported discovery with exact endpoints and explicit token authentication.
async fn discovery(State(state): State<Arc<ProviderState>>) -> Json<serde_json::Value> {
    Json(
        serde_json::json!({"issuer":state.origin,"authorization_endpoint":format!("{}/authorize",state.origin),"token_endpoint":format!("{}/token",state.origin),"jwks_uri":format!("{}/jwks",state.origin),"response_types_supported":["code"],"id_token_signing_alg_values_supported":["ES256"],"token_endpoint_auth_methods_supported":["client_secret_post"]}),
    )
}
/// Exact authorization parameters stored by the independent upstream.
#[derive(Deserialize, Serialize)]
struct Authorization {
    /// Must be code.
    response_type: String,
    /// Registered upstream client.
    client_id: String,
    /// Exact callback URL.
    redirect_uri: String,
    /// Required OIDC scopes.
    scope: String,
    /// Caller state returned unchanged.
    state: String,
    /// ID token nonce.
    nonce: String,
    /// PKCE digest.
    code_challenge: String,
    /// Must be S256.
    code_challenge_method: String,
}
/// Upstream browser login simulation; local tests already control the fixture account.
async fn authorize(
    State(state): State<Arc<ProviderState>>,
    Query(input): Query<Authorization>,
) -> Redirect {
    assert_eq!(input.client_id, "fixture-client");
    assert_eq!(input.response_type, "code");
    assert_eq!(input.code_challenge_method, "S256");
    let code = uuid::Uuid::new_v4().to_string();
    let mut callback = url::Url::parse(&input.redirect_uri).unwrap();
    callback
        .query_pairs_mut()
        .append_pair("state", &input.state)
        .append_pair("code", &code);
    state.codes.lock().unwrap().insert(code, input);
    Redirect::to(callback.as_str())
}
/// Upstream token exchange proves that the service uses the original callback and PKCE secret.
async fn token(
    State(state): State<Arc<ProviderState>>,
    Form(input): Form<HashMap<String, String>>,
) -> Json<serde_json::Value> {
    assert_eq!(input["client_secret"], "fixture-provider-secret");
    assert_eq!(input["client_id"], "fixture-client");
    assert_eq!(input["grant_type"], "authorization_code");
    let original = state.codes.lock().unwrap().remove(&input["code"]).unwrap();
    assert_eq!(input["redirect_uri"], original.redirect_uri);
    assert_eq!(
        B64.encode(Sha256::digest(input["code_verifier"].as_bytes())),
        original.code_challenge
    );
    let now = jiff::Timestamp::now().as_second();
    let nonce = if *state.bad_nonce.lock().unwrap() {
        "wrong-nonce"
    } else {
        &original.nonce
    };
    let mut claims = serde_json::json!({"iss":state.origin,"sub":*state.subject.lock().unwrap(),"aud":"fixture-client","iat":now,"exp":now+300,"nonce":nonce,"email":*state.email.lock().unwrap(),"email_verified":true,"name":"External Customer"});
    if let Some(age) = *state.auth_age.lock().unwrap() {
        claims["auth_time"] = (now - age).into();
    }
    let header = B64.encode(br#"{"alg":"ES256","kid":"fixture-key","typ":"JWT"}"#);
    let body = B64.encode(serde_json::to_vec(&claims).unwrap());
    let message = format!("{header}.{body}");
    let signature = state
        .key
        .sign(&ring::rand::SystemRandom::new(), message.as_bytes())
        .unwrap();
    Json(
        serde_json::json!({"id_token":format!("{message}.{}",B64.encode(signature.as_ref())),"access_token":"upstream-access-secret","token_type":"Bearer","expires_in":300}),
    )
}
/// Independent public key document.
async fn jwks(State(state): State<Arc<ProviderState>>) -> Json<serde_json::Value> {
    let key = state.key.public_key().as_ref();
    Json(
        serde_json::json!({"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","kid":"fixture-key","x":B64.encode(&key[1..33]),"y":B64.encode(&key[33..])}]}),
    )
}
