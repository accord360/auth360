//! A deliberately small OAuth resource server for exercising Auth360 against a real Rust API.
//!
//! It accepts Auth360 ES256 access tokens only after fetching the issuer's JWKS and verifying the
//! signed JWT locally.  It does not call Auth360 per request, does not accept unsigned tokens, and
//! does not treat a parsed claim as trusted until the signature and issuer/audience/expiry checks
//! pass.

use std::{
    env,
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    extract::{Path, State},
    http::{StatusCode, header},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
struct AppState {
    http: reqwest::Client,
    issuer: Arc<str>,
    jwks_url: Arc<str>,
    audience: Arc<str>,
    required_scope: Option<Arc<str>>,
}

#[derive(Clone, Deserialize, Serialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Jwk {
    kid: String,
    kty: String,
    crv: String,
    x: String,
    y: String,
    #[serde(rename = "use")]
    usage: Option<String>,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    kid: String,
}

#[derive(Deserialize)]
struct AccessTokenClaims {
    #[serde(default)]
    authz_model: Option<String>,
    iss: String,
    #[serde(default)]
    aud: Audience,
    exp: i64,
    #[serde(default)]
    scope: String,
}

#[derive(Default, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
    #[default]
    Missing,
}

impl Audience {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::One(value) => value == expected,
            Self::Many(values) => values.iter().any(|value| value == expected),
            Self::Missing => false,
        }
    }
}

#[tokio::main]
async fn main() {
    let issuer = required_env("AUTH360_ISSUER");
    let jwks_url = env::var("AUTH360_JWKS_URL").unwrap_or_else(|_| format!("{issuer}/jwks.json"));
    let audience = required_env("AUTH360_AUDIENCE");
    let required_scope = env::var("AUTH360_REQUIRED_SCOPE")
        .ok()
        .filter(|value| !value.is_empty());
    let address: SocketAddr = env::var("HELLO_SERVER_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:4010".into())
        .parse()
        .expect("HELLO_SERVER_ADDR must be a socket address");
    let state = AppState {
        http: reqwest::Client::new(),
        issuer: Arc::from(issuer),
        jwks_url: Arc::from(jwks_url),
        audience: Arc::from(audience),
        required_scope: required_scope.map(Arc::from),
    };
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("failed to bind hello resource server");
    eprintln!("hello resource server listening on http://{address}");
    axum::serve(
        listener,
        Router::new()
            .route("/hello/{name}", get(hello))
            .with_state(state),
    )
    .await
    .expect("hello resource server failed");
}

async fn hello(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<String, StatusCode> {
    let token = bearer_token(&headers)?;
    validate_access_token(&state, token).await?;
    Ok(hello_message(&name))
}

fn hello_message(name: &str) -> String {
    format!("Hello, {name}")
}

fn bearer_token(headers: &axum::http::HeaderMap) -> Result<&str, StatusCode> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    value
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty())
        .ok_or(StatusCode::UNAUTHORIZED)
}

async fn validate_access_token(state: &AppState, token: &str) -> Result<(), StatusCode> {
    let jwks: JwkSet = state
        .http
        .get(state.jwks_url.as_ref())
        .send()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .error_for_status()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .json()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    verify_access_token(
        TokenRequirements::from(state),
        token,
        &jwks,
        unix_timestamp()?,
    )
}

#[derive(Clone, Copy)]
struct TokenRequirements<'a> {
    issuer: &'a str,
    audience: &'a str,
    required_scope: Option<&'a str>,
}

impl<'a> From<&'a AppState> for TokenRequirements<'a> {
    fn from(state: &'a AppState) -> Self {
        Self {
            issuer: state.issuer.as_ref(),
            audience: state.audience.as_ref(),
            required_scope: state.required_scope.as_deref(),
        }
    }
}

struct ParsedJwt<'a> {
    header_segment: &'a str,
    claims_segment: &'a str,
    signature: Vec<u8>,
    header: JwtHeader,
}

fn verify_access_token(
    requirements: TokenRequirements<'_>,
    token: &str,
    jwks: &JwkSet,
    now: i64,
) -> Result<(), StatusCode> {
    let parsed = parse_compact_jwt(token)?;
    let key = jwks
        .keys
        .iter()
        .find(|key| {
            key.kid == parsed.header.kid
                && key.kty == "EC"
                && key.crv == "P-256"
                && key.usage.as_deref().is_none_or(|usage| usage == "sig")
        })
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let public_key = p256_public_key(key)?;
    let signed = format!("{}.{}", parsed.header_segment, parsed.claims_segment);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
        .verify(signed.as_bytes(), &parsed.signature)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let claims: AccessTokenClaims = decode_segment(parsed.claims_segment)?;
    validate_claims(requirements, &claims, now)
}

fn parse_compact_jwt(token: &str) -> Result<ParsedJwt<'_>, StatusCode> {
    let mut segments = token.split('.');
    let header_segment = segments.next().ok_or(StatusCode::UNAUTHORIZED)?;
    let claims_segment = segments.next().ok_or(StatusCode::UNAUTHORIZED)?;
    let signature_segment = segments.next().ok_or(StatusCode::UNAUTHORIZED)?;
    if segments.next().is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let header: JwtHeader = decode_segment(header_segment)?;
    if header.alg != "ES256" {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let signature = URL_SAFE_NO_PAD
        .decode(signature_segment)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    if signature.len() != 64 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(ParsedJwt {
        header_segment,
        claims_segment,
        signature,
        header,
    })
}

fn validate_claims(
    requirements: TokenRequirements<'_>,
    claims: &AccessTokenClaims,
    now: i64,
) -> Result<(), StatusCode> {
    if claims.authz_model.as_deref() != Some("resource_scopes_v1")
        || claims.iss != requirements.issuer
        || !claims.aud.contains(requirements.audience)
        || claims.exp <= now
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if let Some(scope) = requirements.required_scope
        && !claims
            .scope
            .split_ascii_whitespace()
            .any(|value| value == scope)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

fn unix_timestamp() -> Result<i64, StatusCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StatusCode::UNAUTHORIZED)?
        .as_secs()
        .try_into()
        .map_err(|_| StatusCode::UNAUTHORIZED)
}

fn decode_segment<T: for<'de> Deserialize<'de>>(segment: &str) -> Result<T, StatusCode> {
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    serde_json::from_slice(&bytes).map_err(|_| StatusCode::UNAUTHORIZED)
}

fn p256_public_key(key: &Jwk) -> Result<Vec<u8>, StatusCode> {
    let x = URL_SAFE_NO_PAD
        .decode(&key.x)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let y = URL_SAFE_NO_PAD
        .decode(&key.y)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut public_key = Vec::with_capacity(65);
    public_key.push(0x04);
    public_key.extend(x);
    public_key.extend(y);
    Ok(public_key)
}

fn required_env(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} must be set"))
}

#[cfg(test)]
mod tests {
    use super::{
        AccessTokenClaims, Audience, Jwk, JwkSet, TokenRequirements, bearer_token, hello_message,
        parse_compact_jwt, verify_access_token,
    };
    use axum::{
        Json, Router,
        extract::{Path, State},
        http::{HeaderMap, HeaderValue, header},
        routing::get,
    };
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };

    const TEST_SIGNING_KEY_PKCS8: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgS9dhTwlXTct8LI66p+Op2kuisUrynHKVYYuG35LvdXmhRANCAAQaHpyDJ4jS2w18/6RDqX9O8cTrH/9pE+B2eEOUrxRV/wW02oQB/dLM47S7L4QB+aS5y81yW/S0ghU3BlvtVq37";

    fn requirements(required_scope: Option<&str>) -> TokenRequirements<'_> {
        TokenRequirements {
            issuer: "http://auth360.test/realms/demo",
            audience: "hello-api",
            required_scope,
        }
    }

    fn signing_key() -> EcdsaKeyPair {
        let key = STANDARD
            .decode(TEST_SIGNING_KEY_PKCS8)
            .expect("test key is valid base64url");
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &key, &SystemRandom::new())
            .expect("test key is valid P-256 PKCS#8")
    }

    fn jwks(key: &EcdsaKeyPair) -> JwkSet {
        let public_key = key.public_key().as_ref();
        JwkSet {
            keys: vec![Jwk {
                kid: "test-key".into(),
                kty: "EC".into(),
                crv: "P-256".into(),
                x: URL_SAFE_NO_PAD.encode(&public_key[1..33]),
                y: URL_SAFE_NO_PAD.encode(&public_key[33..]),
                usage: Some("sig".into()),
            }],
        }
    }

    fn signed_token(
        key: &EcdsaKeyPair,
        issuer: &str,
        audience: &str,
        exp: i64,
        scope: &str,
    ) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"test-key"}"#);
        let claims = URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "authz_model": "resource_scopes_v1",
                "iss": issuer,
                "aud": audience,
                "exp": exp,
                "scope": scope,
            })
            .to_string(),
        );
        let signed = format!("{header}.{claims}");
        let signature = key
            .sign(&SystemRandom::new(), signed.as_bytes())
            .expect("test key can sign");
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }

    async fn serve_jwks(jwk_set: JwkSet) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test server binds a local port");
        let address = listener
            .local_addr()
            .expect("test server has a local address");
        let router = Router::new()
            .route(
                "/jwks.json",
                get(|State(jwk_set): State<JwkSet>| async move { Json(jwk_set) }),
            )
            .with_state(jwk_set);
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("test JWKS server runs");
        });
        (format!("http://{address}/jwks.json"), task)
    }

    #[test]
    fn audience_accepts_string_or_array_but_not_missing() {
        assert!(Audience::One("hello-api".into()).contains("hello-api"));
        assert!(Audience::Many(vec!["other".into(), "hello-api".into()]).contains("hello-api"));
        assert!(!Audience::Missing.contains("hello-api"));
    }

    #[test]
    fn bearer_parser_rejects_everything_except_a_non_empty_bearer_token() {
        let mut headers = HeaderMap::new();
        assert!(bearer_token(&headers).is_err());
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert!(bearer_token(&headers).is_err());
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer access-token"),
        );
        assert_eq!(bearer_token(&headers).unwrap(), "access-token");
    }

    #[test]
    fn compact_jwt_parser_rejects_missing_malformed_unsigned_and_unsupported_tokens() {
        let signature = URL_SAFE_NO_PAD.encode([0_u8; 64]);
        let claims = URL_SAFE_NO_PAD.encode("{}");
        let unsupported_header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","kid":"test-key"}"#);
        assert!(parse_compact_jwt("").is_err());
        assert!(parse_compact_jwt("one.two").is_err());
        assert!(parse_compact_jwt("one.two.three.four").is_err());
        assert!(parse_compact_jwt(&format!("{unsupported_header}.{claims}.{signature}")).is_err());
    }

    #[tokio::test]
    async fn verified_token_allows_the_hello_response() {
        let key = signing_key();
        let token = signed_token(
            &key,
            "http://auth360.test/realms/demo",
            "hello-api",
            super::unix_timestamp().expect("current time is available") + 3_600,
            "hello:read",
        );
        let (jwks_url, jwks_server) = serve_jwks(jwks(&key)).await;
        let state = super::AppState {
            http: reqwest::Client::new(),
            issuer: "http://auth360.test/realms/demo".into(),
            jwks_url: jwks_url.into(),
            audience: "hello-api".into(),
            required_scope: Some("hello:read".into()),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).expect("token is a header value"),
        );
        let response = super::hello(State(state), Path("Ada".into()), headers)
            .await
            .expect("verified request succeeds");
        jwks_server.abort();
        assert_eq!(response, hello_message("Ada"));
    }

    #[test]
    fn verifier_rejects_invalid_key_signature_issuer_audience_and_expiry() {
        let key = signing_key();
        let valid_jwks = jwks(&key);
        let token = signed_token(
            &key,
            "http://auth360.test/realms/demo",
            "hello-api",
            2_000,
            "hello:read",
        );
        let invalid_key = JwkSet {
            keys: vec![Jwk {
                x: URL_SAFE_NO_PAD.encode([0_u8; 31]),
                ..valid_jwks.keys[0].clone()
            }],
        };
        assert!(verify_access_token(requirements(None), &token, &invalid_key, 1_000).is_err());

        let (signed, signature) = token
            .rsplit_once('.')
            .expect("signed token has a signature");
        let mut invalid_signature = URL_SAFE_NO_PAD
            .decode(signature)
            .expect("signature is base64url");
        invalid_signature[0] ^= 1;
        let invalid_signature = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(invalid_signature));
        assert!(
            verify_access_token(requirements(None), &invalid_signature, &valid_jwks, 1_000)
                .is_err()
        );

        let wrong_issuer = signed_token(
            &key,
            "http://wrong.test/realms/demo",
            "hello-api",
            2_000,
            "",
        );
        assert!(
            verify_access_token(requirements(None), &wrong_issuer, &valid_jwks, 1_000).is_err()
        );
        let wrong_audience = signed_token(
            &key,
            "http://auth360.test/realms/demo",
            "other-api",
            2_000,
            "",
        );
        assert!(
            verify_access_token(requirements(None), &wrong_audience, &valid_jwks, 1_000).is_err()
        );
        let expired = signed_token(
            &key,
            "http://auth360.test/realms/demo",
            "hello-api",
            1_000,
            "",
        );
        assert!(verify_access_token(requirements(None), &expired, &valid_jwks, 1_000).is_err());
    }

    #[test]
    fn required_scope_is_enforced_after_signature_and_claim_verification() {
        let key = signing_key();
        let no_scope = signed_token(
            &key,
            "http://auth360.test/realms/demo",
            "hello-api",
            2_000,
            "profile",
        );
        assert!(
            verify_access_token(
                requirements(Some("hello:read")),
                &no_scope,
                &jwks(&key),
                1_000
            )
            .is_err()
        );
        let claims: AccessTokenClaims = serde_json::from_str(
            r#"{"authz_model":"resource_scopes_v1","iss":"http://auth360.test/realms/demo","aud":"hello-api","exp":2000,"scope":"profile hello:read"}"#,
        )
        .expect("claims deserialize");
        assert_eq!(claims.scope, "profile hello:read");
        let matching_scope = signed_token(
            &key,
            "http://auth360.test/realms/demo",
            "hello-api",
            2_000,
            &claims.scope,
        );
        assert!(
            verify_access_token(
                requirements(Some("hello:read")),
                &matching_scope,
                &jwks(&key),
                1_000
            )
            .is_ok()
        );
    }
    #[test]
    fn access_model_marker_is_required_even_without_a_scope_requirement() {
        for marker in [None, Some("legacy"), Some("resource_scopes_v1")] {
            let claims = AccessTokenClaims {
                authz_model: marker.map(str::to_owned),
                iss: "http://auth360.test/realms/demo".into(),
                aud: Audience::One("hello-api".into()),
                exp: 2000,
                scope: "hello:read".into(),
            };
            assert_eq!(
                super::validate_claims(requirements(None), &claims, 1000).is_ok(),
                marker == Some("resource_scopes_v1")
            );
        }
    }
}
