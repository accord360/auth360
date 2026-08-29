//! `/register` — self-service Tenant creation for the management plane.

use dioxus::prelude::*;
use shared::SecretInput;

use crate::routes::Route;

#[component]
pub fn Signup() -> Element {
    let deployment = use_server_future(crate::api::identity::console_deployment)?;
    let mut email = use_signal(String::new);
    let mut display_name = use_signal(String::new);
    let mut tenant_name = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut submitted = use_signal(|| false);
    let mut submitting = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    rsx! {
        main { class: "landing-shell",
            header { class: "landing-header",
                Link { class: "landing-brand", to: Route::Landing {}, crate::components::compositions::ProductMark {} span { "Auth360" } }
                a { class: "landing-nav-console", href: "/auth/start?return_to=/tenants", "Log in" }
            }
            section { class: "panel", style: "max-width: 42rem; margin: 4rem auto",
                div { class: "panel-header", h1 { class: "panel-title", "Create your Auth360 Tenant" } }
                div { class: "panel-body",
                    if submitted() {
                        h2 { "Check your email" }
                        match deployment() {
                            Some(Ok(deployment)) if deployment.local_environment => rsx! {
                                p { "If the address can be registered, a fresh verification link was printed to the local API console." }
                            },
                            _ => rsx! {
                                p { "If the address can be registered, a fresh verification link has been sent." }
                            },
                        }
                        button { class: "landing-button landing-button-secondary", onclick: move |_| {
                            let value = email();
                            spawn(async move {
                                let _ = crate::api::identity::resend_management_signup(
                                    crate::api::identity::ResendManagementSignup { email: value },
                                ).await;
                            });
                        }, "Resend verification" }
                    } else {
                        form { onsubmit: move |event| {
                            event.prevent_default();
                            submitting.set(true);
                            error.set(None);
                            let request = crate::api::identity::StartManagementSignup {
                                email: email().trim().into(),
                                display_name: display_name().trim().into(),
                                tenant_name: tenant_name().trim().into(),
                                password: SecretInput(password()),
                            };
                            password.set(String::new());
                            spawn(async move {
                                match crate::api::identity::start_management_signup(request).await {
                                    Ok(_) => submitted.set(true),
                                    Err(value) => error.set(Some(crate::state::safe_error_message(&value))),
                                }
                                submitting.set(false);
                            });
                        },
                            div { class: "form-grid",
                                label { class: "field", span { "Email" } crate::components::input::Input { r#type: "email", autocomplete: "email", required: true, maxlength: 320, value: email, oninput: move |event: FormEvent| email.set(event.value()) } }
                                label { class: "field", span { "Your name" } crate::components::input::Input { autocomplete: "name", required: true, maxlength: 200, value: display_name, oninput: move |event: FormEvent| display_name.set(event.value()) } }
                                label { class: "field full", span { "Tenant name" } crate::components::input::Input { required: true, maxlength: 200, value: tenant_name, oninput: move |event: FormEvent| tenant_name.set(event.value()) } }
                                label { class: "field full",
                                    span { "Password" }
                                    crate::components::input::PasswordInput {
                                        autocomplete: "new-password", required: true, minlength: 12, maxlength: 1024,
                                        value: password, oninput: move |event: FormEvent| password.set(event.value())
                                    }
                                }
                            }
                            if let Some(value) = error() { p { class: "error-text", role: "alert", "{value}" } }
                            div { class: "form-actions", button { class: "landing-button landing-button-primary", r#type: "submit", disabled: submitting(), if submitting() { "Submitting…" } else { "Sign up" } } }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("signup.rs");

    #[test]
    fn signup_does_not_persist_password_or_verifier_in_browser_state() {
        let signup = SOURCE
            .split("pub fn Signup()")
            .nth(1)
            .expect("signup route exists");
        assert!(signup.contains("password.set(String::new())"));
        assert!(!signup.contains("localStorage"));
        assert!(!signup.contains("sessionStorage"));
        assert!(!signup.contains("URLSearchParams"));
    }
}
