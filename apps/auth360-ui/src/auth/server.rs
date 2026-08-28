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
use shared::SecretInput;

use crate::components::compositions::ProductMark;

const DEFAULT_API_URL: &str = "http://localhost:3001";
pub(crate) const MANAGEMENT_SESSION_COOKIE: &str = "auth360_management_session";
const CSRF_COOKIE: &str = "auth360_management_csrf";

#[derive(Clone)]
pub(crate) struct ManagementConfig {
    pub base: String,
    pub secure_cookies: bool,
    pub deployment_mode: String,
    pub standalone_realm_id: Option<String>,
    pub local_environment: bool,
}

pub(crate) fn access_config() -> ServerFnResult<ManagementConfig> {
    let deployment_mode =
        env::var("AUTH360_UI_ACCESS_MODE").unwrap_or_else(|_| "management".into());
    let standalone_realm_id = match deployment_mode.as_str() {
        "management" => None,
        "standalone" => Some(
            env::var("AUTH360_UI_STANDALONE_REALM_ID")
                .ok()
                .filter(|value| valid_realm_id(value))
                .ok_or_else(|| {
                    fail_closed(
                        "standalone mode requires AUTH360_UI_STANDALONE_REALM_ID in rlm_* format",
                    )
                })?,
        ),
        _ => {
            return Err(fail_closed(
                "AUTH360_UI_ACCESS_MODE must be management or standalone",
            ));
        }
    };
    let local_environment = match env::var("ENVIRONMENT")
        .unwrap_or_else(|_| "local".into())
        .as_str()
    {
        "local" => true,
        "dev" | "qa" | "prod" => false,
        _ => {
            return Err(fail_closed("ENVIRONMENT must be local, dev, qa, or prod"));
        }
    };
    let base = env::var("API_URL")
        .unwrap_or_else(|_| DEFAULT_API_URL.into())
        .trim_end_matches('/')
        .to_owned();
    validate_http_url(&base, "API_URL")?;
    let secure_cookies = env::var("AUTH360_UI_SECURE_COOKIES")
        .map(|value| value == "true")
        .unwrap_or(false);
    Ok(ManagementConfig {
        base,
        secure_cookies,
        deployment_mode,
        standalone_realm_id,
        local_environment,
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
    let handle = cookie(&headers, MANAGEMENT_SESSION_COOKIE)
        .filter(|value| valid_secret(value, "mss"))
        .ok_or_else(|| unauthenticated(crate::state::MANAGEMENT_SESSION_REQUIRED))?;
    Ok((config.base, handle))
}

pub(crate) fn router(router: Router) -> Router {
    router
        .route("/auth/start", get(start_login))
        .route("/login", get(login_page))
        .route("/auth/interaction/login", post(authenticate_interaction))
        .route(
            "/auth/interaction/consent",
            post(decide_interaction_consent),
        )
        // The API's signed verification link is intentionally handled by the BFF before Dioxus
        // can hydrate it. The one-time verifier never becomes browser application state.
        .route("/signup", get(verify_signup_link))
        // The emailed Realm-User credential-recovery link, handled the same way: a plain
        // server-rendered form, never a hydrated one, so the recovery token and the chosen
        // password never become browser application state.
        .route("/recover", get(recovery_page).post(complete_recovery))
        .route("/auth/authenticate", post(authenticate))
        .route("/logout", get(logout_page))
        .route("/auth/logout", post(logout))
}

#[derive(Deserialize)]
struct SignupVerificationQuery {
    token: Option<String>,
}

#[derive(Serialize)]
struct ManagementVerificationRequest {
    token: SecretInput,
}

#[derive(Deserialize)]
struct ManagementSignupVerification {
    session_handle: String,
    session_expires_at: String,
}

#[derive(Serialize)]
struct ManagementAuthenticateRequest {
    email: String,
    password: SecretInput,
}

#[derive(Deserialize)]
struct ManagementSessionEstablished {
    session_handle: String,
    session_expires_at: String,
}

#[derive(Serialize)]
struct ManagementLogoutRequest {
    session_handle: SecretInput,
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
        // `/register` is the normal public form; `/signup` is reserved for the emailed
        // verification capability and must not render a hydrated form that can retain it.
        return Redirect::to("/register").into_response();
    };
    let verification: ManagementSignupVerification = match management_api_json(
        &config,
        "/signup/verify",
        &ManagementVerificationRequest {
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
    let Ok((session_cookie, csrf_cookie)) = management_session_cookie_values(
        &verification.session_handle,
        &verification.session_expires_at,
    ) else {
        return verification_link_failure("unavailable");
    };
    // Signup creates a management User and its first Tenant, not a Realm. Enter the Tenant
    // dashboard rather than the retired Realm-onboarding screen.
    let mut response = Redirect::to("/tenants").into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, session_cookie);
    response
        .headers_mut()
        .append(header::SET_COOKIE, csrf_cookie);
    response
}

#[derive(Deserialize)]
struct RecoveryQuery {
    token: Option<String>,
}

#[derive(Serialize)]
struct CompleteRecoveryRequest {
    token: SecretInput,
    password: SecretInput,
}

#[derive(Deserialize)]
struct RecoveryCompleted {
    #[allow(dead_code)]
    realm_id: String,
    #[allow(dead_code)]
    realm_user_id: String,
}

/// A recovery link is opened by hand in a browser, exactly like a signup-verification link, so an
/// unusable token has to render a page a person can act on rather than a bare transport status.
fn recovery_link_failure() -> Response {
    Html(auth_document(
        "Recovery link unusable",
        &dioxus::ssr::render_element(rsx! {
            main { class: "management-login-shell",
                section { class: "management-login-card",
                    div { class: "management-login-brand", ProductMark { class: "management-login-mark" } strong { "Auth360" } }
                    h1 { "This recovery link is no longer usable" }
                    p { "It may have already been used, or it may have expired. Ask an administrator to start a new recovery." }
                }
            }
        }),
        "",
    ))
    .into_response()
}

async fn recovery_page(Query(query): Query<RecoveryQuery>) -> Response {
    let Some(token) = query.token.filter(|value| valid_secret(value, "rcv")) else {
        return recovery_link_failure();
    };
    Html(recovery_document(&token, None)).into_response()
}

fn recovery_document(token: &str, error: Option<&str>) -> String {
    let body = dioxus::ssr::render_element(rsx! {
        main { class: "management-login-shell",
            section { class: "management-login-card",
                div { class: "management-login-brand", ProductMark { class: "management-login-mark" } strong { "Auth360" } }
                h1 { "Set a new password" }
                p { "Choose a new password to finish recovering access to your account." }
                if error == Some("invalid") {
                    p { class: "login-error", role: "alert", "This recovery link is no longer usable." }
                } else if error == Some("unavailable") {
                    p { class: "login-error", role: "alert", "Recovery is temporarily unavailable. Please try again." }
                }
                form { method: "post", action: "/recover",
                    input { r#type: "hidden", name: "token", value: "{token}" }
                    label { "New password"
                        div { class: "password-input-control",
                            input { id: "recovery-password", r#type: "password", name: "password", autocomplete: "new-password", required: true, minlength: 12, maxlength: 1024 }
                            button { id: "password-visibility-toggle", r#type: "button", aria_label: "Show password", aria_pressed: "false", title: "Show password",
                                span { id: "password-show-icon", Eye { size: "18px", stroke: "currentColor" } }
                                span { id: "password-hide-icon", hidden: true, EyeOff { size: "18px", stroke: "currentColor" } }
                            }
                        }
                    }
                    button { class: "management-login-submit", r#type: "submit", "Set password" }
                }
            }
        }
    });
    let script = PASSWORD_TOGGLE_SCRIPT.replace("__PASSWORD_ID__", "recovery-password");
    auth_document("Set a new password", &body, &script)
}

#[derive(Deserialize)]
struct RecoveryForm {
    token: String,
    password: String,
}

async fn complete_recovery(Form(form): Form<RecoveryForm>) -> Response {
    if !valid_secret(&form.token, "rcv") {
        return recovery_link_failure();
    }
    if form.password.len() < 12 || form.password.len() > 1024 {
        return Html(recovery_document(&form.token, Some("invalid"))).into_response();
    }
    let Ok(config) = access_config() else {
        return Html(recovery_document(&form.token, Some("unavailable"))).into_response();
    };
    let result: Result<RecoveryCompleted, _> = public_api_json(
        &config,
        "/realm/recovery/complete",
        &CompleteRecoveryRequest {
            token: SecretInput(form.token.clone()),
            password: SecretInput(form.password),
        },
    )
    .await;
    match result {
        Ok(_) => Html(auth_document(
            "Password set",
            &dioxus::ssr::render_element(rsx! {
                main { class: "management-login-shell",
                    section { class: "management-login-card",
                        div { class: "management-login-brand", ProductMark { class: "management-login-mark" } strong { "Auth360" } }
                        h1 { "Your password has been set" }
                        p { "You can now sign in to the application that sent you here using your new password." }
                    }
                }
            }),
            "",
        ))
        .into_response(),
        Err(ServerFnError::ServerError { code: 401, .. }) => recovery_link_failure(),
        Err(_) => Html(recovery_document(&form.token, Some("unavailable"))).into_response(),
    }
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
    interaction: Option<String>,
}

async fn login_page(Query(query): Query<LoginQuery>) -> Result<Html<String>, StatusCode> {
    let config = access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if let Some(handle) = query.interaction {
        if !valid_secret(&handle, "aix") {
            return Err(StatusCode::NOT_FOUND);
        }
        return hosted_interaction_document(&config, &handle)
            .await
            .map(Html)
            .map_err(|_| StatusCode::NOT_FOUND);
    }
    let return_to = query.return_to.unwrap_or_else(|| "/console".into());
    validate_return_to(&return_to)?;
    Ok(Html(management_login_document(
        &return_to,
        query.error.as_deref(),
    )))
}

fn management_login_document(return_to: &str, error: Option<&str>) -> String {
    login_document("management-password", "Email", "email", return_to, error)
}

#[derive(Deserialize)]
struct InteractionView {
    stage: String,
    client_name: String,
    scopes: Vec<InteractionScope>,
}

#[derive(Deserialize)]
struct InteractionScope {
    name: String,
    description: String,
}

#[derive(Serialize)]
struct HostedLoginRequest {
    email: String,
    password: SecretInput,
}

#[derive(Serialize)]
struct HostedConsentRequest {
    approve: bool,
}

#[derive(Deserialize)]
struct HostedConsentResult {
    redirect_to: String,
}

#[derive(Deserialize)]
struct HostedLoginForm {
    interaction: String,
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct HostedConsentForm {
    interaction: String,
    approve: String,
}

async fn hosted_interaction_document(
    config: &ManagementConfig,
    handle: &str,
) -> ServerFnResult<String> {
    let interaction: InteractionView =
        public_api_get(config, &format!("/oauth/interaction/{handle}")).await?;
    let body = match interaction.stage.as_str() {
        "awaiting_login" => dioxus::ssr::render_element(rsx! {
            main { class: "management-login-shell",
                section { class: "management-login-card",
                    div { class: "management-login-brand", ProductMark { class: "management-login-mark" } strong { "Auth360" } }
                    h1 { "Sign in to continue" }
                    p { "{interaction.client_name} is requesting access to your Realm account." }
                    form { method: "post", action: "/auth/interaction/login",
                        input { r#type: "hidden", name: "interaction", value: "{handle}" }
                        label { "Email" input { name: "email", r#type: "email", autocomplete: "username", required: true, maxlength: 320 } }
                        label { "Password" input { r#type: "password", name: "password", autocomplete: "current-password", required: true, maxlength: 1024 } }
                        button { class: "management-login-submit", r#type: "submit", "Continue" }
                    }
                }
            }
        }),
        "awaiting_consent" => dioxus::ssr::render_element(rsx! {
            main { class: "management-login-shell",
                section { class: "management-login-card",
                    div { class: "management-login-brand", ProductMark { class: "management-login-mark" } strong { "Auth360" } }
                    h1 { "Review access" }
                    p { "{interaction.client_name} is requesting:" }
                    ul { for scope in interaction.scopes { li { strong { "{scope.name}" } " — {scope.description}" } } }
                    form { method: "post", action: "/auth/interaction/consent",
                        input { r#type: "hidden", name: "interaction", value: "{handle}" }
                        button { class: "management-login-submit", name: "approve", value: "true", r#type: "submit", "Allow" }
                        button { class: "management-login-submit", name: "approve", value: "false", r#type: "submit", "Deny" }
                    }
                }
            }
        }),
        _ => return Err(unauthenticated("hosted interaction is unavailable")),
    };
    Ok(auth_document("Continue to application", &body, ""))
}

async fn authenticate_interaction(
    Form(form): Form<HostedLoginForm>,
) -> Result<Response, StatusCode> {
    let config = access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if !valid_secret(&form.interaction, "aix")
        || !(3..=320).contains(&form.email.len())
        || form.password.is_empty()
        || form.password.len() > 1024
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let _: serde_json::Value = public_api_json(
        &config,
        &format!("/oauth/interaction/{}/login", form.interaction),
        &HostedLoginRequest {
            email: form.email,
            password: SecretInput(form.password),
        },
    )
    .await
    .map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok(Redirect::to(&format!("/login?interaction={}", form.interaction)).into_response())
}

async fn decide_interaction_consent(
    Form(form): Form<HostedConsentForm>,
) -> Result<Response, StatusCode> {
    let config = access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if !valid_secret(&form.interaction, "aix") {
        return Err(StatusCode::NOT_FOUND);
    }
    let approve = match form.approve.as_str() {
        "true" => true,
        "false" => false,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let result: HostedConsentResult = public_api_json(
        &config,
        &format!("/oauth/interaction/{}/consent", form.interaction),
        &HostedConsentRequest { approve },
    )
    .await
    .map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok(Redirect::temporary(&result.redirect_to).into_response())
}

const PASSWORD_TOGGLE_SCRIPT: &str = r#"<script>(()=>{const input=document.getElementById('__PASSWORD_ID__');const button=document.getElementById('password-visibility-toggle');const show=document.getElementById('password-show-icon');const hide=document.getElementById('password-hide-icon');button.addEventListener('click',()=>{const reveal=input.type==='password';input.type=reveal?'text':'password';const label=reveal?'Hide password':'Show password';button.setAttribute('aria-label',label);button.setAttribute('aria-pressed',String(reveal));button.setAttribute('title',label);show.hidden=reveal;hide.hidden=!reveal;});})();</script>"#;

const AUTH_PAGE_STYLE: &str = r#":root{color-scheme:dark;font-family:Inter,ui-sans-serif,system-ui,sans-serif;background:#0b100e;color:#f5f7f6}*{box-sizing:border-box}body{margin:0}.management-login-shell{min-height:100vh;display:grid;place-items:center;padding:1.5rem}.management-login-card{width:min(100%,26rem);padding:2rem;border:1px solid #29332e;border-radius:.85rem;background:#121915;box-shadow:0 1.5rem 4rem #0008}.management-login-brand{display:flex;align-items:center;gap:.65rem;margin-bottom:2rem}.management-login-mark{display:block;width:2rem;height:2rem;object-fit:contain}h1{margin:0 0 .5rem;font-size:1.75rem}p{margin:0 0 1.5rem;color:#aab6b0;line-height:1.5}.login-error{padding:.7rem;border:1px solid #8c3b42;border-radius:.5rem;color:#ffc2c7;background:#36171a}.signup-link{margin:1rem 0 0;text-align:center;font-size:.9rem}.signup-link a{color:#5ee0a1}form,label{display:grid;gap:.45rem}form{gap:1rem}label{font-size:.85rem;font-weight:650}input{width:100%;min-height:2.75rem;padding:.65rem .75rem;border:1px solid #36423c;border-radius:.55rem;color:#f5f7f6;background:#0d1310;font:inherit}input:focus{border-color:#39c783;outline:3px solid #39c7832b}.password-input-control{position:relative;display:flex;align-items:center}.password-input-control input{padding-right:3rem}#password-visibility-toggle{position:absolute;right:.4rem;display:grid;place-items:center;width:2rem;height:2rem;padding:0;border:0;border-radius:.4rem;color:#aab6b0;background:transparent;cursor:pointer}#password-visibility-toggle:hover{color:#fff;background:#1c2822}#password-visibility-toggle:focus-visible{outline:2px solid #39c783;outline-offset:1px}#password-visibility-toggle span{display:grid}#password-visibility-toggle span[hidden]{display:none}.management-login-submit{min-height:2.75rem;margin-top:.4rem;border:0;border-radius:.55rem;color:#fff;background:#138a57;font:inherit;font-weight:750;cursor:pointer}.management-login-submit:hover{background:#17a467}"#;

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
        main { class: "management-login-shell",
            section { class: "management-login-card",
                div { class: "management-login-brand", ProductMark { class: "management-login-mark" } strong { "Auth360" } }
                h1 { "Sign in to Auth360" }
                p { "Use your verified management email to manage your Tenants." }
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
                        a { href: "/register", "request a new link" }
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
                    button { class: "management-login-submit", r#type: "submit", "Sign in" }
                }
                p { class: "signup-link", "New to Auth360? " a { href: "/register", "Create a management User" } }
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
    let established: ManagementSessionEstablished = match authenticate_management_user(
        &config,
        &ManagementAuthenticateRequest {
            email,
            password: SecretInput(form.password),
        },
    )
    .await
    {
        Ok(value) => value,
        Err(ManagementAuthenticationFailure::Invalid) => {
            return Ok(Redirect::to(&login_location(&return_to, Some("invalid"))).into_response());
        }
        Err(ManagementAuthenticationFailure::Unavailable) => {
            return Ok(
                Redirect::to(&login_location(&return_to, Some("unavailable"))).into_response(),
            );
        }
    };
    let max_age = session_cookie_max_age(&established.session_expires_at)?;
    let csrf = format!("csrf.{}", random_secret()?);
    let mut response = Redirect::to(&return_to).into_response();
    append_cookie(
        &mut response,
        MANAGEMENT_SESSION_COOKIE,
        &established.session_handle,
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
        main { class: "management-login-shell",
            section { class: "management-login-card",
                div { class: "management-login-brand", ProductMark { class: "management-login-mark" } strong { "Auth360" } }
                h1 { "Sign Out of Auth360?" }
                p { "This ends your session on this device. You will need to sign in again to reach your Tenants." }
                form { method: "post", action: "/auth/logout",
                    input { r#type: "hidden", name: "csrf_token", value: csrf }
                    button { class: "management-login-submit", r#type: "submit", "Sign Out" }
                }
                p { class: "signup-link", a { href: "/console", "Stay signed in" } }
            }
        }
    });
    Ok(Html(auth_document("Sign Out of Auth360", &body, "")))
}

#[derive(Deserialize)]
struct LogoutForm {
    csrf_token: String,
}

async fn logout(headers: HeaderMap, Form(form): Form<LogoutForm>) -> Result<Response, StatusCode> {
    let session = cookie(&headers, MANAGEMENT_SESSION_COOKIE).ok_or(StatusCode::UNAUTHORIZED)?;
    let cookie_csrf = cookie(&headers, CSRF_COOKIE).ok_or(StatusCode::UNAUTHORIZED)?;
    if form.csrf_token != cookie_csrf || !valid_secret(&form.csrf_token, "csrf") {
        return Err(StatusCode::FORBIDDEN);
    }
    let config = access_config().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let _: serde_json::Value = management_api_json(
        &config,
        "/session/logout",
        &ManagementLogoutRequest {
            session_handle: SecretInput(session),
        },
    )
    .await
    .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let mut response = Redirect::to("/").into_response();
    clear_cookie(
        &mut response,
        MANAGEMENT_SESSION_COOKIE,
        config.secure_cookies,
    )?;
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

fn valid_realm_id(value: &str) -> bool {
    value.starts_with("rlm_")
        && (5..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn validate_return_to(value: &str) -> Result<(), StatusCode> {
    let path = value.split(['?', '#']).next().unwrap_or(value);
    if value.starts_with('/')
        && !value.starts_with("//")
        && !value.contains(['\n', '\r', '\\'])
        && (path == "/"
            || path == "/console"
            || path == "/onboarding"
            || path == "/tenants"
            || path.starts_with("/tenants/")
            || path.starts_with("/realm/")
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

pub(crate) fn management_session_cookie_values(
    handle: &str,
    expires_at: &str,
) -> ServerFnResult<(HeaderValue, HeaderValue)> {
    let config = access_config()?;
    if !valid_secret(handle, "mss") {
        return Err(fail_closed(
            "Auth360 returned an invalid management Session handle",
        ));
    }
    let max_age = session_cookie_max_age(expires_at)
        .map_err(|_| fail_closed("Auth360 returned an invalid management Session expiry"))?;
    let csrf = format!(
        "csrf.{}",
        random_secret().map_err(|_| fail_closed("management CSRF token generation failed"))?
    );
    Ok((
        cookie_value(
            MANAGEMENT_SESSION_COOKIE,
            handle,
            max_age,
            true,
            config.secure_cookies,
        )?,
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
    HeaderValue::from_str(&cookie)
        .map_err(|_| fail_closed("Unable to establish management Session"))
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
        && !["mss", "csrf"]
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

async fn management_api_json<T: DeserializeOwned>(
    config: &ManagementConfig,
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
        .map_err(|_| fail_closed("Auth360 management API is unavailable"))?;
    if !response.status().is_success() {
        return Err(unauthenticated("management request was rejected"));
    }
    response
        .json()
        .await
        .map_err(|_| fail_closed("Auth360 management API returned an invalid response"))
}

async fn public_api_get<T: DeserializeOwned>(
    config: &ManagementConfig,
    path: &str,
) -> ServerFnResult<T> {
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .map_err(ServerFnError::new)?
        .get(format!("{}{path}", config.base))
        .send()
        .await
        .map_err(|_| fail_closed("Auth360 hosted interaction is unavailable"))?;
    if !response.status().is_success() {
        return Err(unauthenticated("hosted interaction was rejected"));
    }
    response
        .json()
        .await
        .map_err(|_| fail_closed("Auth360 hosted interaction returned an invalid response"))
}

async fn public_api_json<T: DeserializeOwned>(
    config: &ManagementConfig,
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
        .map_err(|_| fail_closed("Auth360 hosted interaction is unavailable"))?;
    if !response.status().is_success() {
        return Err(unauthenticated("hosted interaction was rejected"));
    }
    response
        .json()
        .await
        .map_err(|_| fail_closed("Auth360 hosted interaction returned an invalid response"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ManagementAuthenticationFailure {
    Invalid,
    Unavailable,
}

async fn authenticate_management_user(
    config: &ManagementConfig,
    body: &ManagementAuthenticateRequest,
) -> Result<ManagementSessionEstablished, ManagementAuthenticationFailure> {
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .map_err(|_| ManagementAuthenticationFailure::Unavailable)?
        .post(format!("{}/authenticate", config.base))
        .json(body)
        .send()
        .await
        .map_err(|_| ManagementAuthenticationFailure::Unavailable)?;
    if response.status().is_client_error() {
        return Err(ManagementAuthenticationFailure::Invalid);
    }
    if !response.status().is_success() {
        return Err(ManagementAuthenticationFailure::Unavailable);
    }
    response
        .json()
        .await
        .map_err(|_| ManagementAuthenticationFailure::Unavailable)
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
        AUTH_PAGE_STYLE, MANAGEMENT_SESSION_COOKIE, append_cookie, auth_document,
        expired_cookie_value, login_location, management_login_document, recovery_document,
        session_cookie_max_age, valid_secret, validate_return_to, verification_link_failure,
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
    fn management_login_uses_dioxus_icons_without_persisting_passwords() {
        let html = management_login_document("/console", None);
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
    fn management_login_distinguishes_denials_from_backend_outages() {
        let invalid = management_login_document("/console", Some("invalid"));
        assert!(invalid.contains("Email or password is incorrect."));
        assert!(!invalid.contains("temporarily unavailable"));

        let unavailable = management_login_document("/console", Some("unavailable"));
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
            MANAGEMENT_SESSION_COOKIE,
            "mss.abcdefghijklmnopqrstuvwxyz0123456789",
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
            expired_cookie_value(MANAGEMENT_SESSION_COOKIE, true)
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
        let login = management_login_document("/console", None);
        let logout = auth_document(
            "Sign Out of Auth360",
            "<main class=\"management-login-shell\"></main>",
            "",
        );
        for (name, document) in [("login", &login), ("logout", &logout)] {
            assert!(
                document.contains(AUTH_PAGE_STYLE),
                "{name} page ships without the shared stylesheet"
            );
            assert!(
                document.contains("management-login-shell"),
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
        let document = management_login_document("/console", Some("verification_link"));
        assert!(document.contains("This verification link is no longer usable."));
        // Sign-in and resend are both reachable from the page.
        assert!(document.contains(r#"action="/auth/authenticate""#));
        assert!(document.contains(r#"href="/register""#));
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
        let document = management_login_document("/console", Some("verification_link"));
        assert!(!document.contains("vfy."));
        assert!(!document.contains("token"));
    }

    #[test]
    fn api_opaque_secret_prefixes_use_the_protocol_dot_delimiter() {
        assert!(valid_secret(
            "mss.abcdefghijklmnopqrstuvwxyz0123456789",
            "mss"
        ));
        assert!(valid_secret(
            "csrf.abcdefghijklmnopqrstuvwxyz0123456789",
            "csrf"
        ));
        assert!(!valid_secret(
            "mss_abcdefghijklmnopqrstuvwxyz0123456789",
            "mss"
        ));
        assert!(valid_secret(
            "aix.abcdefghijklmnopqrstuvwxyz0123456789",
            "aix"
        ));
    }

    /// The recovery form is a plain server-rendered document, exactly like the login and
    /// hosted-interaction forms — the token and the chosen password must never become browser
    /// application state a script could read back out.
    #[test]
    fn recovery_form_is_server_rendered_without_hydration_or_persisted_secrets() {
        let document = recovery_document("rcv.opaquehandle0123456789", None);
        assert!(document.contains(AUTH_PAGE_STYLE));
        assert!(document.contains("management-login-shell"));
        assert!(document.contains(r#"action="/recover""#));
        assert!(document.contains(r#"type="password""#));
        assert!(document.contains(r#"value="rcv.opaquehandle0123456789""#));
        assert!(!document.contains("initial_dioxus_hydration_data"));
        assert!(!document.contains("localStorage"));
        assert!(!document.contains("sessionStorage"));
    }

    #[test]
    fn recovery_errors_are_bounded_and_never_echo_the_token() {
        let invalid = recovery_document("rcv.opaquehandle0123456789", Some("invalid"));
        assert!(invalid.contains("This recovery link is no longer usable."));
        let unavailable = recovery_document("rcv.opaquehandle0123456789", Some("unavailable"));
        assert!(unavailable.contains("Recovery is temporarily unavailable"));
        assert!(!unavailable.contains("consumed"));
        assert!(!unavailable.contains("expired"));
    }

    #[test]
    fn hosted_interactions_are_server_rendered_with_only_an_opaque_handle() {
        let source = include_str!("server.rs");
        let hosted = source
            .split("async fn hosted_interaction_document")
            .nth(1)
            .and_then(|value| value.split("async fn authenticate_interaction").next())
            .expect("hosted interaction renderer exists");
        assert!(hosted.contains("client_name"));
        assert!(hosted.contains("scope.name"));
        assert!(hosted.contains("value: \"{handle}\""));
        assert!(!hosted.contains("initial_dioxus_hydration_data"));
        assert!(!hosted.contains("password:"));
    }
}
