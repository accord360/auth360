//! Realm-aware hosted User login. Authentication decisions remain in the API.

use dioxus::prelude::*;
use shared::{CompleteUserPasswordAuthenticationRequest, SecretInput};

use crate::{
    api::server_functions::{
        complete_user_password_authentication, get_user_authentication_interaction,
    },
    components::button::Button,
    state::safe_error_message,
};

#[component]
pub fn HostedUserLoginPage(interaction: String) -> Element {
    let interaction_for_request = interaction.clone();
    let presentation = use_server_future(move || {
        get_user_authentication_interaction(interaction_for_request.clone())
    })?;
    let mut email = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut submitting = use_signal(|| false);
    let mut failure = use_signal(|| None::<String>);
    let mut authenticated = use_signal(|| false);

    rsx! {
        main { class: "hosted-login-shell",
            section { class: "hosted-login-card",
                div { class: "brand hosted-login-brand",
                    span { class: "brand-mark", "A" }
                    span { class: "brand-copy", strong { "Auth360" } span { "Secure sign in" } }
                }
                match presentation() {
                    None => rsx! {
                        h1 { class: "page-title", "Preparing sign in…" }
                        p { class: "page-description", "Loading the trusted Realm context." }
                    },
                    Some(Err(_)) => rsx! { RestartLogin {} },
                    Some(Ok(context)) if authenticated() => rsx! {
                        h1 { class: "page-title", "Signed in" }
                        p { class: "page-description", "Your Session for {context.realm_name} is ready." }
                        p { class: "field-help", "Return to the application that asked you to sign in." }
                    },
                    Some(Ok(context)) => {
                        let submitted_interaction = interaction.clone();
                        rsx! {
                            p { class: "eyebrow", "Realm" }
                            h1 { class: "page-title", "Sign in to {context.realm_name}" }
                            p { class: "page-description", "Use your Realm User email and password." }
                            form {
                                class: "form-grid hosted-login-form",
                                autocomplete: "on",
                                onsubmit: move |event| {
                                    event.prevent_default();
                                    if submitting() {
                                        return;
                                    }
                                    submitting.set(true);
                                    failure.set(None);
                                    let request = CompleteUserPasswordAuthenticationRequest {
                                        interaction: SecretInput(submitted_interaction.clone()),
                                        email: email().trim().to_owned(),
                                        password: SecretInput(password()),
                                    };
                                    password.set(String::new());
                                    spawn(async move {
                                        match complete_user_password_authentication(request).await {
                                            Ok(_) => authenticated.set(true),
                                            Err(error) => {
                                                // Preserve only the generic public message; the API deliberately
                                                // gives unknown Users and wrong passwords the same response.
                                                let _ = safe_error_message(&error);
                                                failure.set(Some("Email or password was not accepted. Try again.".into()));
                                            }
                                        }
                                        password.set(String::new());
                                        submitting.set(false);
                                    });
                                },
                                label { class: "field full",
                                    span { "Email" }
                                    input {
                                        class: "text-input",
                                        r#type: "email",
                                        name: "email",
                                        autocomplete: "username",
                                        required: true,
                                        maxlength: 320,
                                        value: email,
                                        oninput: move |event| email.set(event.value())
                                    }
                                }
                                label { class: "field full",
                                    span { "Password" }
                                    input {
                                        class: "text-input",
                                        r#type: "password",
                                        name: "password",
                                        autocomplete: "current-password",
                                        required: true,
                                        maxlength: 1024,
                                        value: password,
                                        oninput: move |event| password.set(event.value())
                                    }
                                }
                                if let Some(message) = failure() {
                                    p { class: "error-text full", role: "alert", "{message}" }
                                }
                                Button {
                                    class: "full",
                                    r#type: "submit",
                                    disabled: submitting(),
                                    if submitting() { "Signing in…" } else { "Sign in" }
                                }
                            }
                            p { class: "field-help hosted-login-expiry", "This sign-in request expires at {context.expires_at}." }
                        }
                    },
                }
            }
        }
    }
}

#[component]
fn RestartLogin() -> Element {
    rsx! {
        h1 { class: "page-title", "Sign-in request unavailable" }
        p { class: "page-description", "This request is invalid, expired, or already used." }
        p { class: "field-help", "Return to the application and start sign in again." }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("login.rs");

    #[test]
    fn hosted_login_keeps_secret_fields_out_of_persistent_browser_surfaces() {
        let production = SOURCE.split("#[cfg(test)]").next().unwrap();
        assert!(!production.contains("localStorage"));
        assert!(!production.contains("sessionStorage"));
        assert!(!production.contains("JsonInspector"));
        assert!(!production.contains("password={"));
        assert!(production.contains("password.set(String::new())"));
        assert!(!production.contains("console.log"));
        assert!(!production.contains("tracing::"));
        assert!(!production.contains("dbg!("));
        assert!(!production.contains("document.cookie"));
        assert!(!production.contains("Session handle"));
    }
}
