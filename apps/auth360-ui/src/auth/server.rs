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
    AuthenticateInteractionRequest, CompleteConsoleLoginRequest, ConsoleLoginStart,
    ConsoleSessionEstablished, ConsoleSessionResolution, InteractionCompletion,
    ResolveConsoleSessionRequest, RevokeAccountSessionRequest, RevokeConsoleSessionRequest,
    SecretInput, StartConsoleLoginRequest, VerifyAccountSignupRequest,
};

use crate::components::compositions::ProductMark;

const DEFAULT_API_URL: &str = "http://localhost:3001";
const SESSION_COOKIE: &str = "auth360_session";
const USER_SESSION_COOKIE: &str = "auth360_user_session";
const PENDING_COOKIE: &str = "auth360_pending";
const CSRF_COOKIE: &str = "auth360_csrf";

#[derive(Clone)]
pub(crate) enum AccessConfig {
    Bootstrap { base: String, token: String },
    Account(AccountConfig),
    Operator(OperatorConfig),
}

#[derive(Clone)]
pub(crate) struct AccountConfig {
    pub base: String,
    pub secure_cookies: bool,
}

#[derive(Clone)]
pub(crate) struct OperatorConfig {
    pub base: String,
    pub client_id: String,
    pub client_secret: String,
    pub callback_url: String,
    pub realm_slug: String,
    pub secure_cookies: bool,
}

pub(crate) fn access_config() -> ServerFnResult<AccessConfig> {
    let mode = env::var("AUTH360_UI_ACCESS_MODE").unwrap_or_else(|_| {
        if env::var("AUTH360_UI_BOOTSTRAP_MODE").is_ok() {
            "development_bootstrap".into()
        } else {
            "account".into()
        }
    });
    let base = env::var("API_URL")
        .unwrap_or_else(|_| DEFAULT_API_URL.into())
        .trim_end_matches('/')
        .to_owned();
    validate_http_url(&base, "API_URL")?;
    match mode.as_str() {
        "development_bootstrap" => {
            let environment = env::var("AUTH360_UI_BOOTSTRAP_MODE")
                .map_err(|_| fail_closed("AUTH360_UI_BOOTSTRAP_MODE is required"))?;
            let token = env::var("AUTH360_BOOTSTRAP_ADMIN_TOKEN")
                .map_err(|_| fail_closed("development bootstrap credential is not configured"))?;
            if !matches!(environment.as_str(), "development" | "test") || token.len() < 32 {
                return Err(fail_closed(
                    "development bootstrap configuration is invalid",
                ));
            }
            Ok(AccessConfig::Bootstrap { base, token })
        }
        "account" => {
            let secure_cookies = env::var("AUTH360_UI_SECURE_COOKIES")
                .map(|value| value == "true")
                .unwrap_or(false);
            Ok(AccessConfig::Account(AccountConfig {
                base,
                secure_cookies,
            }))
        }
        "operator" => {
            let client_id = required("AUTH360_CONSOLE_CLIENT_ID")?;
            let client_secret = required("AUTH360_CONSOLE_CLIENT_SECRET")?;
            let callback_url = required("AUTH360_CONSOLE_CALLBACK_URL")?;
            let realm_slug = required("AUTH360_OPERATOR_REALM_SLUG")?;
            let callback = validate_http_url(&callback_url, "AUTH360_CONSOLE_CALLBACK_URL")?;
            if !client_id.starts_with("cli_")
                || client_id.len() > 128
                || client_secret.len() < 32
                || realm_slug.is_empty()
                || realm_slug.len() > 63
                || callback.path() != "/auth/callback"
                || callback.query().is_some()
            {
                return Err(fail_closed("operator console configuration is invalid"));
            }
            let secure_cookies = callback.scheme() == "https";
            Ok(AccessConfig::Operator(OperatorConfig {
                base,
                client_id,
                client_secret,
                callback_url,
                realm_slug,
                secure_cookies,
            }))
        }
        _ => Err(fail_closed(
            "AUTH360_UI_ACCESS_MODE must be account, development_bootstrap, or operator",
        )),
    }
}

fn required(name: &str) -> ServerFnResult<String> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| fail_closed(&format!("{name} is required")))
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
    match access_config()? {
        AccessConfig::Bootstrap { base, .. } => Ok(base),
        AccessConfig::Account(config) => Ok(config.base),
        AccessConfig::Operator(config) => Ok(config.base),
    }
}

pub(crate) async fn management_credential() -> ServerFnResult<(String, String)> {
    match access_config()? {
        AccessConfig::Bootstrap { base, token } => Ok((base, token)),
        AccessConfig::Account(config) => {
            let headers: HeaderMap = dioxus::fullstack::FullstackContext::extract().await?;
            let handle = cookie(&headers, SESSION_COOKIE)
                .filter(|value| valid_secret(value, "acs"))
                .ok_or_else(|| unauthenticated("account session is required"))?;
            Ok((config.base, handle))
        }
        AccessConfig::Operator(config) => {
            let headers: HeaderMap = dioxus::fullstack::FullstackContext::extract().await?;
            let handle = cookie(&headers, SESSION_COOKIE)
                .ok_or_else(|| unauthenticated("operator session is required"))?;
            let resolution: ConsoleSessionResolution = match api_json(
                &config,
                "/operator-console/sessions/resolve",
                &ResolveConsoleSessionRequest {
                    session_handle: SecretInput(handle),
                },
            )
            .await
            {
                Ok(resolution) => resolution,
                Err(error) => {
                    if matches!(&error, ServerFnError::ServerError { code: 401, .. })
                        && let Some(context) = dioxus::fullstack::FullstackContext::current()
                    {
                        context.add_response_header(
                            header::SET_COOKIE,
                            expired_cookie_value(SESSION_COOKIE, config.secure_cookies),
                        );
                    }
                    return Err(error);
                }
            };
            Ok((config.base, resolution.access_token.0))
        }
    }
}

pub(crate) fn router(router: Router) -> Router {
    router
        .route("/auth/start", get(start_login))
        .route("/login", get(login_page))
        .route("/signup/verify", get(verify_signup_link))
        .route("/auth/authenticate", post(authenticate))
        .route("/auth/callback", get(callback))
        .route("/logout", get(logout_page))
        .route("/auth/logout", post(logout))
}

#[derive(Deserialize)]
struct SignupVerificationQuery {
    token: Option<String>,
}

async fn verify_signup_link(
    Query(query): Query<SignupVerificationQuery>,
) -> Result<Response, StatusCode> {
    let config = match access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)? {
        AccessConfig::Account(config) => config,
        AccessConfig::Bootstrap { .. } | AccessConfig::Operator(_) => {
            return Err(StatusCode::NOT_FOUND);
        }
    };
    let token = query
        .token
        .filter(|value| valid_secret(value, "vfy"))
        .ok_or(StatusCode::BAD_REQUEST)?;
    let verification: AccountSignupVerification = account_api_json(
        &config,
        "/account/signup/verify",
        &VerifyAccountSignupRequest {
            token: SecretInput(token),
        },
    )
    .await
    .map_err(|error| match error {
        ServerFnError::ServerError { code: 401, .. } => StatusCode::UNAUTHORIZED,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    if !verification.verified {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let (handle, expires_at) = verification
        .session_handle
        .zip(verification.session_expires_at)
        .ok_or(StatusCode::BAD_GATEWAY)?;
    let (session_cookie, csrf_cookie) = account_session_cookie_values(&handle.0, &expires_at)
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let mut response = Redirect::to("/onboarding").into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, session_cookie);
    response
        .headers_mut()
        .append(header::SET_COOKIE, csrf_cookie);
    Ok(response)
}

#[derive(Deserialize)]
struct StartQuery {
    return_to: Option<String>,
}

async fn start_login(Query(query): Query<StartQuery>) -> Result<Response, StatusCode> {
    let return_to = query.return_to.unwrap_or_else(|| "/".into());
    validate_return_to(&return_to)?;
    if matches!(
        access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        AccessConfig::Account(_)
    ) {
        return Ok(Redirect::temporary(&login_location(&return_to, None)).into_response());
    }
    let config = operator_config()?;
    let state = random_secret()?;
    let pkce = random_secret()?;
    let start: ConsoleLoginStart = api_json(
        &config,
        "/operator-console/sessions/start",
        &StartConsoleLoginRequest {
            state: SecretInput(state),
            pkce_verifier: SecretInput(pkce),
            redirect_uri: config.callback_url.clone(),
            return_to,
        },
    )
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let mut response = Redirect::temporary(&start.authorization_url).into_response();
    append_cookie(
        &mut response,
        PENDING_COOKIE,
        &start.pending_handle.0,
        i64::from(start.expires_in),
        true,
        config.secure_cookies,
    )?;
    Ok(response)
}

#[derive(Deserialize)]
struct LoginQuery {
    interaction: Option<String>,
    return_to: Option<String>,
    error: Option<String>,
}

async fn login_page(Query(query): Query<LoginQuery>) -> Result<Html<String>, StatusCode> {
    if matches!(
        access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        AccessConfig::Account(_)
    ) {
        let return_to = query.return_to.unwrap_or_else(|| "/console".into());
        validate_return_to(&return_to)?;
        return Ok(Html(account_login_document(
            &return_to,
            query.error.as_deref(),
        )));
    }
    let interaction = query
        .interaction
        .filter(|value| valid_secret(value, "int"))
        .ok_or(StatusCode::BAD_REQUEST)?;
    Ok(Html(operator_login_document(&interaction)))
}

fn account_login_document(return_to: &str, error: Option<&str>) -> String {
    login_document(
        "account-password",
        "Email",
        "email",
        return_to,
        error,
        false,
    )
}

fn operator_login_document(interaction: &str) -> String {
    login_document(
        "operator-password",
        "Email or login name",
        "login_name",
        interaction,
        None,
        true,
    )
}

fn login_document(
    password_id: &str,
    identity_label: &str,
    identity_name: &str,
    continuation: &str,
    error: Option<&str>,
    operator: bool,
) -> String {
    let hidden_name = if operator { "interaction" } else { "return_to" };
    let favicon = asset!("/assets/favicon.ico");
    let apple_touch_icon = asset!("/assets/web/apple-touch-icon.png");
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
                }
                form { method: "post", action: "/auth/authenticate",
                    input { r#type: "hidden", name: hidden_name, value: continuation }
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
                if !operator { p { class: "signup-link", "New to Auth360? " a { href: "/signup", "Create an account" } } }
            }
        }
    });
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><link rel="icon" href="{favicon}"><link rel="apple-touch-icon" href="{apple_touch_icon}"><title>Sign in to Auth360</title><style>:root{{color-scheme:dark;font-family:Inter,ui-sans-serif,system-ui,sans-serif;background:#0b100e;color:#f5f7f6}}*{{box-sizing:border-box}}body{{margin:0}}.account-login-shell{{min-height:100vh;display:grid;place-items:center;padding:1.5rem}}.account-login-card{{width:min(100%,26rem);padding:2rem;border:1px solid #29332e;border-radius:.85rem;background:#121915;box-shadow:0 1.5rem 4rem #0008}}.account-login-brand{{display:flex;align-items:center;gap:.65rem;margin-bottom:2rem}}.account-login-mark{{display:block;width:2rem;height:2rem;object-fit:contain}}h1{{margin:0 0 .5rem;font-size:1.75rem}}p{{margin:0 0 1.5rem;color:#aab6b0;line-height:1.5}}.login-error{{padding:.7rem;border:1px solid #8c3b42;border-radius:.5rem;color:#ffc2c7;background:#36171a}}.signup-link{{margin:1rem 0 0;text-align:center;font-size:.9rem}}.signup-link a{{color:#5ee0a1}}form,label{{display:grid;gap:.45rem}}form{{gap:1rem}}label{{font-size:.85rem;font-weight:650}}input{{width:100%;min-height:2.75rem;padding:.65rem .75rem;border:1px solid #36423c;border-radius:.55rem;color:#f5f7f6;background:#0d1310;font:inherit}}input:focus{{border-color:#39c783;outline:3px solid #39c7832b}}.password-input-control{{position:relative;display:flex;align-items:center}}.password-input-control input{{padding-right:3rem}}#password-visibility-toggle{{position:absolute;right:.4rem;display:grid;place-items:center;width:2rem;height:2rem;padding:0;border:0;border-radius:.4rem;color:#aab6b0;background:transparent;cursor:pointer}}#password-visibility-toggle:hover{{color:#fff;background:#1c2822}}#password-visibility-toggle:focus-visible{{outline:2px solid #39c783;outline-offset:1px}}#password-visibility-toggle span{{display:grid}}#password-visibility-toggle span[hidden]{{display:none}}.account-login-submit{{min-height:2.75rem;margin-top:.4rem;border:0;border-radius:.55rem;color:#fff;background:#138a57;font:inherit;font-weight:750;cursor:pointer}}.account-login-submit:hover{{background:#17a467}}</style></head><body>{body}<script>(()=>{{const input=document.getElementById('{password_id}');const button=document.getElementById('password-visibility-toggle');const show=document.getElementById('password-show-icon');const hide=document.getElementById('password-hide-icon');button.addEventListener('click',()=>{{const reveal=input.type==='password';input.type=reveal?'text':'password';const label=reveal?'Hide password':'Show password';button.setAttribute('aria-label',label);button.setAttribute('aria-pressed',String(reveal));button.setAttribute('title',label);show.hidden=reveal;hide.hidden=!reveal;}});}})();</script></body></html>"#
    )
}

#[derive(Deserialize)]
struct LoginForm {
    interaction: Option<String>,
    return_to: Option<String>,
    login_name: Option<String>,
    email: Option<String>,
    password: String,
}

async fn authenticate(Form(form): Form<LoginForm>) -> Result<Response, StatusCode> {
    if let AccessConfig::Account(config) =
        access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    {
        let return_to = form.return_to.unwrap_or_else(|| "/console".into());
        validate_return_to(&return_to)?;
        let email = form.email.unwrap_or_default();
        if !(3..=320).contains(&email.len())
            || form.password.is_empty()
            || form.password.len() > 1024
        {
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
                return Ok(
                    Redirect::to(&login_location(&return_to, Some("invalid"))).into_response()
                );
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
        return Ok(response);
    }
    let interaction = form.interaction.unwrap_or_default();
    let login_name = form.login_name.unwrap_or_default();
    if !valid_secret(&interaction, "int")
        || !(3..=320).contains(&login_name.len())
        || form.password.is_empty()
        || form.password.len() > 1024
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let config = operator_config()?;
    let completion: InteractionCompletion = api_json(
        &config,
        &format!(
            "/realms/{}/oauth2/interactions/authenticate",
            config.realm_slug
        ),
        &AuthenticateInteractionRequest {
            interaction: SecretInput(interaction),
            login_name,
            password: SecretInput(form.password),
        },
    )
    .await
    .map_err(|_| StatusCode::UNAUTHORIZED)?;
    validate_callback_redirect(&config.callback_url, &completion.redirect_uri)?;
    Ok(Redirect::to(&completion.redirect_uri).into_response())
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
    state: String,
}

async fn callback(
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, StatusCode> {
    if !valid_secret(&query.code, "cod") || !valid_secret_value(&query.state) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let pending = cookie(&headers, PENDING_COOKIE).ok_or(StatusCode::UNAUTHORIZED)?;
    let config = operator_config()?;
    let established: ConsoleSessionEstablished = api_json(
        &config,
        "/operator-console/sessions/complete",
        &CompleteConsoleLoginRequest {
            pending_handle: SecretInput(pending),
            state: SecretInput(query.state),
            code: SecretInput(query.code),
        },
    )
    .await
    .map_err(|_| StatusCode::UNAUTHORIZED)?;
    validate_return_to(&established.return_to)?;
    let max_age = session_cookie_max_age(&established.expires_at)?;
    let mut response = Redirect::to(&established.return_to).into_response();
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
        &established.csrf_token.0,
        max_age,
        true,
        config.secure_cookies,
    )?;
    clear_cookie(&mut response, PENDING_COOKIE, config.secure_cookies)?;
    Ok(response)
}

async fn logout_page(headers: HeaderMap) -> Result<Html<String>, StatusCode> {
    let csrf = cookie(&headers, CSRF_COOKIE)
        .filter(|value| valid_secret(value, "csrf"))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok(Html(format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Sign out of Auth360</title></head><body><main><h1>Sign out?</h1><form method=\"post\" action=\"/auth/logout\"><input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\"><button type=\"submit\">Sign out</button></form><a href=\"/\">Cancel</a></main></body></html>"
    )))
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
    if let AccessConfig::Account(config) =
        access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    {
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
        return Ok(response);
    }
    let config = operator_config()?;
    let _: shared::LogoutResult = api_json(
        &config,
        "/operator-console/sessions/revoke",
        &RevokeConsoleSessionRequest {
            session_handle: SecretInput(session),
            csrf_token: SecretInput(form.csrf_token),
        },
    )
    .await
    .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let mut response = Redirect::to("/").into_response();
    clear_cookie(&mut response, SESSION_COOKIE, config.secure_cookies)?;
    clear_cookie(&mut response, CSRF_COOKIE, config.secure_cookies)?;
    Ok(response)
}

fn operator_config() -> Result<OperatorConfig, StatusCode> {
    match access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)? {
        AccessConfig::Operator(config) => Ok(config),
        AccessConfig::Bootstrap { .. } | AccessConfig::Account(_) => Err(StatusCode::NOT_FOUND),
    }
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

fn validate_callback_redirect(expected: &str, actual: &str) -> Result<(), StatusCode> {
    let expected = reqwest::Url::parse(expected).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let actual = reqwest::Url::parse(actual).map_err(|_| StatusCode::BAD_GATEWAY)?;
    let query = actual.query_pairs().collect::<Vec<_>>();
    let same_target = expected.scheme() == actual.scheme()
        && expected.host_str() == actual.host_str()
        && expected.port_or_known_default() == actual.port_or_known_default()
        && expected.path() == actual.path()
        && actual.fragment().is_none()
        && query.iter().filter(|(name, _)| name == "code").count() == 1
        && query.iter().filter(|(name, _)| name == "state").count() == 1
        && query
            .iter()
            .all(|(name, _)| matches!(name.as_ref(), "code" | "state"));
    if same_target {
        Ok(())
    } else {
        Err(StatusCode::BAD_GATEWAY)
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

pub(crate) fn user_session_cookie(
    handle: &str,
    absolute_expires_at: &str,
) -> ServerFnResult<HeaderValue> {
    let secure = match access_config()? {
        AccessConfig::Operator(config) => config.secure_cookies,
        AccessConfig::Account(config) => config.secure_cookies,
        // Bootstrap mode is accepted only for development/test, where loopback
        // HTTP is the supported local workflow.
        AccessConfig::Bootstrap { .. } => false,
    };
    user_session_cookie_value(handle, absolute_expires_at, secure)
}

pub(crate) fn account_session_cookie_values(
    handle: &str,
    expires_at: &str,
) -> ServerFnResult<(HeaderValue, HeaderValue)> {
    let config = match access_config()? {
        AccessConfig::Account(config) => config,
        _ => return Err(fail_closed("Account access mode is not configured")),
    };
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

fn user_session_cookie_value(
    handle: &str,
    absolute_expires_at: &str,
    secure: bool,
) -> ServerFnResult<HeaderValue> {
    if !valid_secret(handle, "uss") {
        return Err(fail_closed(
            "Auth360 returned an invalid User Session handle",
        ));
    }
    let max_age = session_cookie_max_age(absolute_expires_at)
        .map_err(|_| fail_closed("Auth360 returned an invalid User Session expiry"))?;
    let mut cookie = format!(
        "{USER_SESSION_COOKIE}={handle}; Path=/; SameSite=Lax; Max-Age={max_age}; HttpOnly"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie)
        .map_err(|_| fail_closed("Auth360 returned an invalid User Session handle"))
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
        && !["cla", "cbs", "acs", "csrf"]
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

async fn api_json<T: DeserializeOwned>(
    config: &OperatorConfig,
    path: &str,
    body: &impl Serialize,
) -> ServerFnResult<T> {
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .map_err(ServerFnError::new)?
        .post(format!("{}{path}", config.base))
        .basic_auth(&config.client_id, Some(&config.client_secret))
        .json(body)
        .send()
        .await
        .map_err(|_| fail_closed("Auth360 operator API is unavailable"))?;
    if !response.status().is_success() {
        return Err(unauthenticated("operator request was rejected"));
    }
    response
        .json()
        .await
        .map_err(|_| fail_closed("Auth360 operator API returned an invalid response"))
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
        SESSION_COOKIE, account_login_document, append_cookie, expired_cookie_value,
        operator_login_document, session_cookie_max_age, user_session_cookie_value, valid_secret,
        validate_callback_redirect, validate_return_to,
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
    fn operator_login_uses_dioxus_icons_without_persisting_passwords() {
        let interaction = "int.abcdefghijklmnopqrstuvwxyz0123456789";
        let html = operator_login_document(interaction);
        assert!(html.contains("type=\"password\""));
        assert!(html.contains("aria-label=\"Show password\""));
        assert!(html.contains("aria-pressed=\"false\""));
        assert!(html.matches("<svg").count() >= 2);
        assert!(html.contains(interaction));
        assert!(!html.contains("localStorage"));
        assert!(!html.contains("sessionStorage"));
        assert!(!html.contains("initial_dioxus_hydration_data"));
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
    fn callback_redirect_is_exact_except_for_code_and_state_query() {
        assert!(
            validate_callback_redirect(
                "https://console.example/auth/callback",
                "https://console.example/auth/callback?code=cod_value&state=state_value"
            )
            .is_ok()
        );
        assert!(
            validate_callback_redirect(
                "https://console.example/auth/callback",
                "https://attacker.example/auth/callback?code=x&state=y"
            )
            .is_err()
        );
        assert!(
            validate_callback_redirect(
                "https://console.example/auth/callback",
                "https://console.example/auth/callback?code=x&state=y&state=z"
            )
            .is_err()
        );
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
            "cbs.abcdefghijklmnopqrstuvwxyz0123456789",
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

    #[test]
    fn application_user_session_handle_exists_only_in_a_bounded_http_only_cookie() {
        let handle = "uss.abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
        let expiry = (Utc::now() + Duration::minutes(5)).to_rfc3339();
        let cookie = user_session_cookie_value(handle, &expiry, true).unwrap();
        let cookie = cookie.to_str().unwrap();
        assert!(cookie.starts_with("auth360_user_session=uss."));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains("Secure"));
        assert!(!cookie.contains("password"));
        assert!(!cookie.contains("verifier"));
        assert!(user_session_cookie_value("uss.too-short", &expiry, true).is_err());
    }

    #[test]
    fn api_opaque_secret_prefixes_use_the_protocol_dot_delimiter() {
        assert!(valid_secret(
            "cla.abcdefghijklmnopqrstuvwxyz0123456789",
            "cla"
        ));
        assert!(valid_secret(
            "int.abcdefghijklmnopqrstuvwxyz0123456789",
            "int"
        ));
        assert!(valid_secret(
            "cod.abcdefghijklmnopqrstuvwxyz0123456789",
            "cod"
        ));
        assert!(valid_secret(
            "csrf.abcdefghijklmnopqrstuvwxyz0123456789",
            "csrf"
        ));
        assert!(!valid_secret(
            "cla_abcdefghijklmnopqrstuvwxyz0123456789",
            "cla"
        ));
    }
}
