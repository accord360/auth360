use std::{env, time::Duration};

use axum::{
    Form, Router,
    extract::Query,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use dioxus::prelude::*;
use dioxus_icons::lucide::{Eye, EyeOff};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use shared::{
    AccountSessionEstablished, AccountSignupVerification, AuthenticateAccountRequest,
    RevokeAccountSessionRequest, SecretInput, VerifyAccountSignupRequest,
};

use crate::components::compositions::ProductMark;

const DEFAULT_API_URL: &str = "http://localhost:3001";
const SESSION_COOKIE: &str = "auth360_session";
const CSRF_COOKIE: &str = "auth360_csrf";

#[derive(Clone)]
pub(crate) struct AccountConfig {
    pub base: String,
    pub secure_cookies: bool,
}

pub(crate) fn access_config() -> ServerFnResult<AccountConfig> {
    let mode = env::var("AUTH360_UI_ACCESS_MODE").unwrap_or_else(|_| "account".into());
    if mode != "account" {
        return Err(fail_closed("AUTH360_UI_ACCESS_MODE must be account"));
    }
    let base = env::var("API_URL")
        .unwrap_or_else(|_| DEFAULT_API_URL.into())
        .trim_end_matches('/')
        .to_owned();
    validate_http_url(&base, "API_URL")?;
    let secure_cookies = env::var("AUTH360_UI_SECURE_COOKIES")
        .map(|value| value == "true")
        .unwrap_or(false);
    Ok(AccountConfig {
        base,
        secure_cookies,
    })
}

fn validate_http_url(value: &str, name: &str) -> ServerFnResult<reqwest::Url> {
    let parsed = reqwest::Url::parse(value)
        .map_err(|_| fail_closed(&format!("{name} must be an absolute HTTP(S) URL")))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(fail_closed(&format!("{name} is not a trusted HTTP(S) URL")));
    }
    Ok(parsed)
}

pub(crate) fn api_base() -> ServerFnResult<String> {
    Ok(access_config()?.base)
}

pub(crate) async fn management_credential() -> ServerFnResult<(String, String)> {
    let config = access_config()?;
    let headers: HeaderMap = dioxus::fullstack::FullstackContext::extract().await?;
    let handle = cookie(&headers, SESSION_COOKIE)
        .filter(|value| valid_secret(value, "acs"))
        .ok_or_else(|| unauthenticated("account session is required"))?;
    Ok((config.base, handle))
}

pub(crate) fn router(router: Router) -> Router {
    router
        .route("/auth/start", get(start_login))
        .route("/login", get(login_page))
        .route("/signup/verify", get(verify_signup_link))
        .route("/auth/authenticate", post(authenticate))
        .route("/logout", get(logout_page))
        .route("/auth/logout", post(logout))
}

#[derive(Deserialize)]
struct SignupVerificationQuery {
    token: Option<String>,
}

/// A verification link is opened by hand in a browser, so every failure has to arrive as a page a
/// person can act on rather than a bare transport status the browser renders as an error screen.
fn verification_link_failure(error: &str) -> Response {
    Redirect::to(&login_location("/console", Some(error))).into_response()
}

async fn verify_signup_link(Query(query): Query<SignupVerificationQuery>) -> Response {
    let Ok(config) = access_config() else {
        return verification_link_failure("unavailable");
    };
    let Some(token) = query.token.filter(|value| valid_secret(value, "vfy")) else {
        return verification_link_failure("verification_link");
    };
    let verification: AccountSignupVerification = match account_api_json(
        &config,
        "/account/signup/verify",
        &VerifyAccountSignupRequest {
            token: SecretInput(token),
        },
    )
    .await
    {
        Ok(value) => value,
        // The API answers 401 identically for consumed, expired, malformed, and claimed-email
        // tokens; the console keeps them indistinguishable.
        Err(ServerFnError::ServerError { code: 401, .. }) => {
            return verification_link_failure("verification_link");
        }
        Err(_) => return verification_link_failure("unavailable"),
    };
    if !verification.verified {
        return verification_link_failure("verification_link");
    }
    let Some((handle, expires_at)) = verification
        .session_handle
        .zip(verification.session_expires_at)
    else {
        return verification_link_failure("unavailable");
    };
    let Ok((session_cookie, csrf_cookie)) = account_session_cookie_values(&handle.0, &expires_at)
    else {
        return verification_link_failure("unavailable");
    };
    let mut response = Redirect::to("/onboarding").into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, session_cookie);
    response
        .headers_mut()
        .append(header::SET_COOKIE, csrf_cookie);
    response
}

#[derive(Deserialize)]
struct StartQuery {
    return_to: Option<String>,
}

async fn start_login(Query(query): Query<StartQuery>) -> Result<Response, StatusCode> {
    let return_to = query.return_to.unwrap_or_else(|| "/".into());
    validate_return_to(&return_to)?;
    access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Redirect::temporary(&login_location(&return_to, None)).into_response())
}

#[derive(Deserialize)]
struct LoginQuery {
    return_to: Option<String>,
    error: Option<String>,
}

async fn login_page(Query(query): Query<LoginQuery>) -> Result<Html<String>, StatusCode> {
    access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let return_to = query.return_to.unwrap_or_else(|| "/console".into());
    validate_return_to(&return_to)?;
    Ok(Html(account_login_document(
        &return_to,
        query.error.as_deref(),
    )))
}

fn account_login_document(return_to: &str, error: Option<&str>) -> String {
    login_document("account-password", "Email", "email", return_to, error)
}

const PASSWORD_TOGGLE_SCRIPT: &str = r#"<script>(()=>{const input=document.getElementById('__PASSWORD_ID__');const button=document.getElementById('password-visibility-toggle');const show=document.getElementById('password-show-icon');const hide=document.getElementById('password-hide-icon');button.addEventListener('click',()=>{const reveal=input.type==='password';input.type=reveal?'text':'password';const label=reveal?'Hide password':'Show password';button.setAttribute('aria-label',label);button.setAttribute('aria-pressed',String(reveal));button.setAttribute('title',label);show.hidden=reveal;hide.hidden=!reveal;});})();</script>"#;

const AUTH_PAGE_STYLE: &str = r#":root{color-scheme:dark;font-family:Inter,ui-sans-serif,system-ui,sans-serif;background:#0b100e;color:#f5f7f6}*{box-sizing:border-box}body{margin:0}.account-login-shell{min-height:100vh;display:grid;place-items:center;padding:1.5rem}.account-login-card{width:min(100%,26rem);padding:2rem;border:1px solid #29332e;border-radius:.85rem;background:#121915;box-shadow:0 1.5rem 4rem #0008}.account-login-brand{display:flex;align-items:center;gap:.65rem;margin-bottom:2rem}.account-login-mark{display:block;width:2rem;height:2rem;object-fit:contain}h1{margin:0 0 .5rem;font-size:1.75rem}p{margin:0 0 1.5rem;color:#aab6b0;line-height:1.5}.login-error{padding:.7rem;border:1px solid #8c3b42;border-radius:.5rem;color:#ffc2c7;background:#36171a}.signup-link{margin:1rem 0 0;text-align:center;font-size:.9rem}.signup-link a{color:#5ee0a1}form,label{display:grid;gap:.45rem}form{gap:1rem}label{font-size:.85rem;font-weight:650}input{width:100%;min-height:2.75rem;padding:.65rem .75rem;border:1px solid #36423c;border-radius:.55rem;color:#f5f7f6;background:#0d1310;font:inherit}input:focus{border-color:#39c783;outline:3px solid #39c7832b}.password-input-control{position:relative;display:flex;align-items:center}.password-input-control input{padding-right:3rem}#password-visibility-toggle{position:absolute;right:.4rem;display:grid;place-items:center;width:2rem;height:2rem;padding:0;border:0;border-radius:.4rem;color:#aab6b0;background:transparent;cursor:pointer}#password-visibility-toggle:hover{color:#fff;background:#1c2822}#password-visibility-toggle:focus-visible{outline:2px solid #39c783;outline-offset:1px}#password-visibility-toggle span{display:grid}#password-visibility-toggle span[hidden]{display:none}.account-login-submit{min-height:2.75rem;margin-top:.4rem;border:0;border-radius:.55rem;color:#fff;background:#138a57;font:inherit;font-weight:750;cursor:pointer}.account-login-submit:hover{background:#17a467}"#;

/// Signed-out pages (sign in, sign out, unusable links) are plain server-rendered HTML with no
/// hydration, so they carry their own styling. Sharing one shell keeps them from drifting into
/// looking like different products — or, worse, like a broken page.
fn auth_document(title: &str, body: &str, script: &str) -> String {
    let favicon = asset!("/assets/favicon.ico");
    let apple_touch_icon = asset!("/assets/web/apple-touch-icon.png");
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><link rel="icon" href="{favicon}"><link rel="apple-touch-icon" href="{apple_touch_icon}"><title>{title}</title><style>{style}</style></head><body>{body}{script}</body></html>"#,
        style = AUTH_PAGE_STYLE
    )
}

fn login_document(
    password_id: &str,
    identity_label: &str,
    identity_name: &str,
    continuation: &str,
    error: Option<&str>,
) -> String {
    let body = dioxus::ssr::render_element(rsx! {
        main { class: "account-login-shell",
            section { class: "account-login-card",
                div { class: "account-login-brand", ProductMark { class: "account-login-mark" } strong { "Auth360" } }
                h1 { "Sign in to Auth360" }
                p { "Use your verified account email to manage your workspaces." }
                if error == Some("invalid") {
                    p { class: "login-error", role: "alert", "Email or password is incorrect." }
                } else if error == Some("unavailable") {
                    p { class: "login-error", role: "alert", "Sign-in is temporarily unavailable. Please try again." }
                } else if error == Some("verification_link") {
                    // One wording for every unusable-link cause. Distinguishing consumed from
                    // expired, malformed, or already-claimed would disclose through the console
                    // exactly what the API refuses to disclose in its response.
                    p { class: "login-error", role: "alert",
                        "This verification link is no longer usable. Sign in below, or "
                        a { href: "/signup", "request a new link" }
                        "."
                    }
                }
                form { method: "post", action: "/auth/authenticate",
                    input { r#type: "hidden", name: "return_to", value: continuation }
                    label { "{identity_label}"
                        input { name: identity_name, autocomplete: "username", required: true, maxlength: 320 }
                    }
                    label { "Password"
                        div { class: "password-input-control",
                            input { id: password_id, r#type: "password", name: "password", autocomplete: "current-password", required: true, maxlength: 1024 }
                            button { id: "password-visibility-toggle", r#type: "button", aria_label: "Show password", aria_pressed: "false", title: "Show password",
                                span { id: "password-show-icon", Eye { size: "18px", stroke: "currentColor" } }
                                span { id: "password-hide-icon", hidden: true, EyeOff { size: "18px", stroke: "currentColor" } }
                            }
                        }
                    }
                    button { class: "account-login-submit", r#type: "submit", "Sign in" }
                }
                p { class: "signup-link", "New to Auth360? " a { href: "/signup", "Create an account" } }
            }
        }
    });
    // Braces are literal JavaScript here, so substitute rather than format!.
    let script = PASSWORD_TOGGLE_SCRIPT.replace("__PASSWORD_ID__", password_id);
    auth_document("Sign in to Auth360", &body, &script)
}

#[derive(Deserialize)]
struct LoginForm {
    return_to: Option<String>,
    email: Option<String>,
    password: String,
}

async fn authenticate(Form(form): Form<LoginForm>) -> Result<Response, StatusCode> {
    let config = access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let return_to = form.return_to.unwrap_or_else(|| "/console".into());
    validate_return_to(&return_to)?;
    let email = form.email.unwrap_or_default();
    if !(3..=320).contains(&email.len()) || form.password.is_empty() || form.password.len() > 1024 {
        return Ok(Redirect::to(&login_location(&return_to, Some("invalid"))).into_response());
    }
    let established: AccountSessionEstablished = match authenticate_account(
        &config,
        &AuthenticateAccountRequest {
            email,
            password: SecretInput(form.password),
        },
    )
    .await
    {
        Ok(value) => value,
        Err(AccountAuthenticationFailure::Invalid) => {
            return Ok(Redirect::to(&login_location(&return_to, Some("invalid"))).into_response());
        }
        Err(AccountAuthenticationFailure::Unavailable) => {
            return Ok(
                Redirect::to(&login_location(&return_to, Some("unavailable"))).into_response(),
            );
        }
    };
    let max_age = session_cookie_max_age(&established.expires_at)?;
    let csrf = format!("csrf.{}", random_secret()?);
    let mut response = Redirect::to(&return_to).into_response();
    append_cookie(
        &mut response,
        SESSION_COOKIE,
        &established.session_handle.0,
        max_age,
        true,
        config.secure_cookies,
    )?;
    append_cookie(
        &mut response,
        CSRF_COOKIE,
        &csrf,
        max_age,
        false,
        config.secure_cookies,
    )?;
    Ok(response)
}

/// Signing out has to be a CSRF-protected POST — a plain `GET /auth/logout` link could be fired by
/// an attacker's `<img>` tag — so the nav link lands on a confirmation that turns it into a form
/// submission. That step only reads as deliberate if it looks like the rest of the product; an
/// unstyled page with a second "Sign out" button reads as the first click having failed.
async fn logout_page(headers: HeaderMap) -> Result<Html<String>, StatusCode> {
    let csrf = cookie(&headers, CSRF_COOKIE)
        .filter(|value| valid_secret(value, "csrf"))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let body = dioxus::ssr::render_element(rsx! {
        main { class: "account-login-shell",
            section { class: "account-login-card",
                div { class: "account-login-brand", ProductMark { class: "account-login-mark" } strong { "Auth360" } }
                h1 { "Sign out of Auth360?" }
                p { "This ends your session on this device. You will need to sign in again to reach your workspaces." }
                form { method: "post", action: "/auth/logout",
                    input { r#type: "hidden", name: "csrf_token", value: csrf }
                    button { class: "account-login-submit", r#type: "submit", "Sign out" }
                }
                p { class: "signup-link", a { href: "/console", "Stay signed in" } }
            }
        }
    });
    Ok(Html(auth_document("Sign out of Auth360", &body, "")))
}

#[derive(Deserialize)]
struct LogoutForm {
    csrf_token: String,
}

async fn logout(headers: HeaderMap, Form(form): Form<LogoutForm>) -> Result<Response, StatusCode> {
    let session = cookie(&headers, SESSION_COOKIE).ok_or(StatusCode::UNAUTHORIZED)?;
    let cookie_csrf = cookie(&headers, CSRF_COOKIE).ok_or(StatusCode::UNAUTHORIZED)?;
    if form.csrf_token != cookie_csrf || !valid_secret(&form.csrf_token, "csrf") {
        return Err(StatusCode::FORBIDDEN);
    }
    let config = access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let _: shared::LogoutResult = account_api_json(
        &config,
        "/account/session/logout",
        &RevokeAccountSessionRequest {
            session_handle: SecretInput(session),
        },
    )
    .await
    .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let mut response = Redirect::to("/").into_response();
    clear_cookie(&mut response, SESSION_COOKIE, config.secure_cookies)?;
    clear_cookie(&mut response, CSRF_COOKIE, config.secure_cookies)?;
    Ok(response)
}

fn random_secret() -> Result<String, StatusCode> {
    let mut bytes = [0_u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn login_location(return_to: &str, error: Option<&str>) -> String {
    let mut url = reqwest::Url::parse("http://localhost/login").expect("fixed login URL");
    url.query_pairs_mut().append_pair("return_to", return_to);
    if let Some(error) = error {
        url.query_pairs_mut().append_pair("error", error);
    }
    format!("/login?{}", url.query().unwrap_or_default())
}

fn valid_secret(value: &str, prefix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .and_then(|value| value.strip_prefix('.'))
        .is_some_and(valid_secret_value)
}

fn valid_secret_value(value: &str) -> bool {
    (16..=512).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn validate_return_to(value: &str) -> Result<(), StatusCode> {
    let path = value.split(['?', '#']).next().unwrap_or(value);
    if value.starts_with('/')
        && !value.starts_with("//")
        && !value.contains(['\n', '\r', '\\'])
        && (path == "/"
            || path == "/console"
            || path == "/onboarding"
            || path == "/realms"
            || path.starts_with("/realms/"))
    {
        Ok(())
    } else {
        Err(StatusCode::BAD_REQUEST)
    }
}

fn session_cookie_max_age(expires_at: &str) -> Result<i64, StatusCode> {
    let expires_at = DateTime::parse_from_rfc3339(expires_at)
        .map_err(|_| StatusCode::BAD_GATEWAY)?
        .with_timezone(&Utc);
    let seconds = (expires_at - Utc::now()).num_seconds();
    if (1..=604_800).contains(&seconds) {
        Ok(seconds)
    } else {
        Err(StatusCode::BAD_GATEWAY)
    }
}

pub(crate) fn account_session_cookie_values(
    handle: &str,
    expires_at: &str,
) -> ServerFnResult<(HeaderValue, HeaderValue)> {
    let config = access_config()?;
    if !valid_secret(handle, "acs") {
        return Err(fail_closed(
            "Auth360 returned an invalid Account Session handle",
        ));
    }
    let max_age = session_cookie_max_age(expires_at)
        .map_err(|_| fail_closed("Auth360 returned an invalid Account Session expiry"))?;
    let csrf = format!(
        "csrf.{}",
        random_secret().map_err(|_| fail_closed("Account CSRF token generation failed"))?
    );
    Ok((
        cookie_value(SESSION_COOKIE, handle, max_age, true, config.secure_cookies)?,
        cookie_value(CSRF_COOKIE, &csrf, max_age, false, config.secure_cookies)?,
    ))
}

fn cookie_value(
    name: &str,
    value: &str,
    max_age: i64,
    http_only: bool,
    secure: bool,
) -> ServerFnResult<HeaderValue> {
    let mut cookie = format!("{name}={value}; Path=/; SameSite=Lax; Max-Age={max_age}");
    if http_only {
        cookie.push_str("; HttpOnly");
    }
    if secure {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).map_err(|_| fail_closed("Unable to establish Account Session"))
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .find_map(|(cookie_name, value)| (cookie_name == name).then(|| value.to_owned()))
}

fn append_cookie(
    response: &mut Response,
    name: &str,
    value: &str,
    max_age: i64,
    http_only: bool,
    secure: bool,
) -> Result<(), StatusCode> {
    if !valid_secret_value(value)
        && !["acs", "csrf"]
            .iter()
            .any(|prefix| valid_secret(value, prefix))
    {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut cookie = format!("{name}={value}; Path=/; SameSite=Lax; Max-Age={max_age}");
    if http_only {
        cookie.push_str("; HttpOnly");
    }
    if secure {
        cookie.push_str("; Secure");
    }
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    );
    Ok(())
}

fn clear_cookie(response: &mut Response, name: &str, secure: bool) -> Result<(), StatusCode> {
    response
        .headers_mut()
        .append(header::SET_COOKIE, expired_cookie_value(name, secure));
    Ok(())
}

fn expired_cookie_value(name: &str, secure: bool) -> HeaderValue {
    let mut cookie = format!("{name}=; Path=/; SameSite=Lax; Max-Age=0; HttpOnly");
    if secure {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).expect("fixed cookie name and attributes are valid")
}

async fn account_api_json<T: DeserializeOwned>(
    config: &AccountConfig,
    path: &str,
    body: &impl Serialize,
) -> ServerFnResult<T> {
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .map_err(ServerFnError::new)?
        .post(format!("{}{path}", config.base))
        .json(body)
        .send()
        .await
        .map_err(|_| fail_closed("Auth360 account API is unavailable"))?;
    if !response.status().is_success() {
        return Err(unauthenticated("account request was rejected"));
    }
    response
        .json()
        .await
        .map_err(|_| fail_closed("Auth360 account API returned an invalid response"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AccountAuthenticationFailure {
    Invalid,
    Unavailable,
}

async fn authenticate_account(
    config: &AccountConfig,
    body: &AuthenticateAccountRequest,
) -> Result<AccountSessionEstablished, AccountAuthenticationFailure> {
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .map_err(|_| AccountAuthenticationFailure::Unavailable)?
        .post(format!("{}/account/authenticate", config.base))
        .json(body)
        .send()
        .await
        .map_err(|_| AccountAuthenticationFailure::Unavailable)?;
    if response.status().is_client_error() {
        return Err(AccountAuthenticationFailure::Invalid);
    }
    if !response.status().is_success() {
        return Err(AccountAuthenticationFailure::Unavailable);
    }
    response
        .json()
        .await
        .map_err(|_| AccountAuthenticationFailure::Unavailable)
}

fn fail_closed(message: &str) -> ServerFnError {
    ServerFnError::ServerError {
        message: message.into(),
        code: 503,
        details: None,
    }
}

fn unauthenticated(message: &str) -> ServerFnError {
    ServerFnError::ServerError {
        message: message.into(),
        code: 401,
        details: None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AUTH_PAGE_STYLE, SESSION_COOKIE, account_login_document, append_cookie, auth_document,
        expired_cookie_value, login_location, session_cookie_max_age, valid_secret,
        validate_return_to, verification_link_failure,
    };
    use axum::{body::Body, http::header, response::Response};
    use chrono::{Duration, SecondsFormat, Utc};

    #[test]
    fn return_targets_are_local() {
        assert!(validate_return_to("/").is_ok());
        assert!(validate_return_to("/console").is_ok());
        assert!(validate_return_to("/onboarding").is_ok());
        assert!(validate_return_to("/realms/rlm_example").is_ok());
        assert!(validate_return_to("//attacker.example").is_err());
        assert!(validate_return_to("/login").is_err());
    }

    #[test]
    fn account_login_uses_dioxus_icons_without_persisting_passwords() {
        let html = account_login_document("/console", None);
        assert!(html.contains("type=\"password\""));
        assert!(html.contains("aria-label=\"Show password\""));
        assert!(html.contains("aria-pressed=\"false\""));
        assert!(html.matches("<svg").count() >= 2);
        assert!(html.contains("name=\"return_to\""));
        assert!(html.contains("/console"));
        assert!(!html.contains("localStorage"));
        assert!(!html.contains("sessionStorage"));
        assert!(!html.contains("initial_dioxus_hydration_data"));
        assert!(!html.contains("interaction"));
        assert!(!html.contains("operator"));
    }

    #[test]
    fn account_login_distinguishes_denials_from_backend_outages() {
        let invalid = account_login_document("/console", Some("invalid"));
        assert!(invalid.contains("Email or password is incorrect."));
        assert!(!invalid.contains("temporarily unavailable"));

        let unavailable = account_login_document("/console", Some("unavailable"));
        assert!(unavailable.contains("Sign-in is temporarily unavailable. Please try again."));
        assert!(!unavailable.contains("Email or password is incorrect."));
        assert!(!unavailable.contains("database"));
    }

    #[test]
    fn session_cookie_lifetime_is_bounded_by_server_expiry() {
        let expiry = (Utc::now() + Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Secs, true);
        let max_age = session_cookie_max_age(&expiry).unwrap();
        assert!((298..=300).contains(&max_age));
        assert!(session_cookie_max_age("not-a-timestamp").is_err());
        let too_long = (Utc::now() + Duration::days(8)).to_rfc3339();
        assert!(session_cookie_max_age(&too_long).is_err());
    }

    #[test]
    fn production_session_cookie_is_secure_http_only_and_same_site() {
        let mut response = Response::new(Body::empty());
        append_cookie(
            &mut response,
            SESSION_COOKIE,
            "acs.abcdefghijklmnopqrstuvwxyz0123456789",
            300,
            true,
            true,
        )
        .unwrap();
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("Max-Age=300"));
        assert!(
            expired_cookie_value(SESSION_COOKIE, true)
                .to_str()
                .unwrap()
                .contains("Max-Age=0; HttpOnly; Secure")
        );
    }

    /// Every signed-out page renders from one shell. An unstyled page reads as a failure, which is
    /// how the sign-out confirmation came across: a white page whose only control said "Sign out"
    /// again, giving no sign the first click had done anything.
    #[test]
    fn signed_out_pages_share_one_styled_shell() {
        let login = account_login_document("/console", None);
        let logout = auth_document(
            "Sign out of Auth360",
            "<main class=\"account-login-shell\"></main>",
            "",
        );
        for (name, document) in [("login", &login), ("logout", &logout)] {
            assert!(
                document.contains(AUTH_PAGE_STYLE),
                "{name} page ships without the shared stylesheet"
            );
            assert!(
                document.contains("account-login-shell"),
                "{name} page does not use the shared layout"
            );
            assert!(
                document.contains("apple-touch-icon"),
                "{name} page drops the brand icons"
            );
        }
    }

    #[test]
    fn unusable_verification_links_render_a_recoverable_page() {
        let document = account_login_document("/console", Some("verification_link"));
        assert!(document.contains("This verification link is no longer usable."));
        // Sign-in and resend are both reachable from the page.
        assert!(document.contains(r#"action="/auth/authenticate""#));
        assert!(document.contains(r#"href="/signup""#));
        // A rendered document, not a bare transport status.
        assert!(document.starts_with("<!doctype html>"));
    }

    #[test]
    fn every_unusable_verification_cause_renders_identical_wording() {
        // Consumed, expired, malformed, and claimed-email all reach the same failure value, so the
        // console cannot disclose which one applied.
        let response = verification_link_failure("verification_link");
        let location = response
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            location,
            login_location("/console", Some("verification_link"))
        );
        assert!(!location.contains("consumed"));
        assert!(!location.contains("expired"));
        assert!(!location.contains("malformed"));
        assert!(!location.contains("claimed"));
    }

    #[test]
    fn verification_failure_pages_disclose_no_token_or_secret() {
        let document = account_login_document("/console", Some("verification_link"));
        assert!(!document.contains("vfy."));
        assert!(!document.contains("token"));
    }

    #[test]
    fn api_opaque_secret_prefixes_use_the_protocol_dot_delimiter() {
        assert!(valid_secret(
            "acs.abcdefghijklmnopqrstuvwxyz0123456789",
            "acs"
        ));
        assert!(valid_secret(
            "csrf.abcdefghijklmnopqrstuvwxyz0123456789",
            "csrf"
        ));
        assert!(!valid_secret(
            "acs_abcdefghijklmnopqrstuvwxyz0123456789",
            "acs"
        ));
    }
}
