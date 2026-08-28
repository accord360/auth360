use dioxus::prelude::*;
use shared::SecretInput;

#[derive(Routable, Clone, PartialEq)]
pub enum Route {
    #[route("/")]
    Landing {},
    #[route("/register")]
    Signup {},
    #[layout(crate::AppShell)]
    #[route("/console")]
    Console {},
    #[route("/tenants")]
    Tenants {},
    #[route("/tenants/:tenant_id")]
    Tenant { tenant_id: String },
    #[route("/tenants/:tenant_id/groups")]
    TenantGroups { tenant_id: String },
    #[route("/tenants/:tenant_id/groups/:group_id")]
    TenantGroup { tenant_id: String, group_id: String },
    #[route("/tenants/:tenant_id/users")]
    TenantUsers { tenant_id: String },
    #[route("/tenants/:tenant_id/users/:user_id")]
    TenantUser { tenant_id: String, user_id: String },
    #[route("/tenants/:tenant_id/resource-sets")]
    TenantResourceSets { tenant_id: String },
    #[route("/tenants/:tenant_id/realms/:realm_id/users")]
    TenantRealmUsers { tenant_id: String, realm_id: String },
    #[route("/tenants/:tenant_id/realms/:realm_id/users/:realm_user_id")]
    TenantRealmUser {
        tenant_id: String,
        realm_id: String,
        realm_user_id: String,
    },
    #[route("/tenants/:tenant_id/realms/:realm_id/groups")]
    TenantRealmGroups { tenant_id: String, realm_id: String },
    #[route("/tenants/:tenant_id/realms/:realm_id/groups/:group_id")]
    TenantRealmGroup {
        tenant_id: String,
        realm_id: String,
        group_id: String,
    },
    #[route("/tenants/:tenant_id/realms/:realm_id/roles")]
    TenantRealmRoles { tenant_id: String, realm_id: String },
    #[route("/tenants/:tenant_id/realms/:realm_id/resources")]
    TenantRealmResources { tenant_id: String, realm_id: String },
    #[route("/tenants/:tenant_id/realms/:realm_id/resources/:resource_id")]
    TenantRealmResource {
        tenant_id: String,
        realm_id: String,
        resource_id: String,
    },
    #[route("/tenants/:tenant_id/realms/:realm_id/clients")]
    TenantRealmClients { tenant_id: String, realm_id: String },
    #[route("/tenants/:tenant_id/realms/:realm_id/clients/:client_id")]
    TenantRealmClient {
        tenant_id: String,
        realm_id: String,
        client_id: String,
    },
    #[route("/tenants/:tenant_id/realms/:realm_id")]
    TenantRealm { tenant_id: String, realm_id: String },
    #[route("/realm/:realm_id")]
    StandaloneRealm { realm_id: String },
    #[route("/realm/:realm_id/users")]
    StandaloneRealmUsers { realm_id: String },
    #[route("/realm/:realm_id/users/:realm_user_id")]
    StandaloneRealmUser {
        realm_id: String,
        realm_user_id: String,
    },
    #[route("/realm/:realm_id/groups")]
    StandaloneRealmGroups { realm_id: String },
    #[route("/realm/:realm_id/groups/:group_id")]
    StandaloneRealmGroup { realm_id: String, group_id: String },
    #[route("/realm/:realm_id/roles")]
    StandaloneRealmRoles { realm_id: String },
    #[route("/realm/:realm_id/resources")]
    StandaloneRealmResources { realm_id: String },
    #[route("/realm/:realm_id/resources/:resource_id")]
    StandaloneRealmResource {
        realm_id: String,
        resource_id: String,
    },
    #[route("/realm/:realm_id/clients")]
    StandaloneRealmClients { realm_id: String },
    #[route("/realm/:realm_id/clients/:client_id")]
    StandaloneRealmClient { realm_id: String, client_id: String },
    #[route("/:..segments")]
    NotFound { segments: Vec<String> },
}

#[component]
pub fn Console() -> Element {
    rsx! {
        header { class: "page-header",
            div {
                h1 { class: "page-title", "Auth360 management" }
                p { class: "page-description", "Select a Tenant to administer its management and Realm identities." }
            }
        }
        Link { class: "button", to: Route::Tenants {}, "View Tenants" }
    }
}

#[component]
pub fn Tenants() -> Element {
    rsx! { crate::features::identity_console::TenantsPage {} }
}

#[component]
pub fn Tenant(tenant_id: String) -> Element {
    rsx! { crate::features::identity_console::TenantPage { tenant_id } }
}

#[component]
pub fn TenantGroups(tenant_id: String) -> Element {
    rsx! { crate::features::management::groups::TenantGroupsPage { tenant_id } }
}

#[component]
pub fn TenantGroup(tenant_id: String, group_id: String) -> Element {
    rsx! { crate::features::management::groups::TenantGroupDetailPage { tenant_id, group_id } }
}

#[component]
pub fn TenantUsers(tenant_id: String) -> Element {
    rsx! { crate::features::management::users::ManagementUsersPage { tenant_id } }
}

#[component]
pub fn TenantUser(tenant_id: String, user_id: String) -> Element {
    rsx! { crate::features::management::users::ManagementUserDetailPage { tenant_id, user_id } }
}

#[component]
pub fn TenantResourceSets(tenant_id: String) -> Element {
    rsx! { crate::features::management::resource_sets::ResourceSetsPage { tenant_id } }
}

/// Awaits the resolved [`crate::features::realm::RealmContext`] (Tenant membership plus flat
/// permission codes) before mounting a Realm screen, so every Realm page renders against the
/// same capability signal rather than each re-deriving it.
fn realm_context(
    tenant_id: Option<String>,
    realm_id: String,
) -> Resource<crate::features::realm::RealmContext> {
    crate::features::realm::overview::use_realm_context(tenant_id, realm_id)
}

#[component]
pub fn TenantRealm(tenant_id: String, realm_id: String) -> Element {
    let context = realm_context(Some(tenant_id), realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::overview::RealmOnboardingPage { context } },
        }
    }
}

#[component]
pub fn TenantRealmUsers(tenant_id: String, realm_id: String) -> Element {
    let context = realm_context(Some(tenant_id), realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::overview::RealmListPage { context, section: crate::features::realm::RealmSection::Users } },
        }
    }
}

#[component]
pub fn TenantRealmUser(tenant_id: String, realm_id: String, realm_user_id: String) -> Element {
    let context = realm_context(Some(tenant_id), realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::users::RealmUserDetailPage { context, realm_user_id } },
        }
    }
}

#[component]
pub fn TenantRealmGroups(tenant_id: String, realm_id: String) -> Element {
    let context = realm_context(Some(tenant_id), realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::overview::RealmListPage { context, section: crate::features::realm::RealmSection::Groups } },
        }
    }
}

#[component]
pub fn TenantRealmGroup(tenant_id: String, realm_id: String, group_id: String) -> Element {
    let context = realm_context(Some(tenant_id), realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::groups::RealmGroupDetailPage { context, group_id } },
        }
    }
}

#[component]
pub fn TenantRealmRoles(tenant_id: String, realm_id: String) -> Element {
    let context = realm_context(Some(tenant_id), realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::roles::RealmRolesPage { context } },
        }
    }
}

#[component]
pub fn TenantRealmResources(tenant_id: String, realm_id: String) -> Element {
    let context = realm_context(Some(tenant_id), realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::resources::RealmResourcesPage { context } },
        }
    }
}

#[component]
pub fn TenantRealmResource(tenant_id: String, realm_id: String, resource_id: String) -> Element {
    let context = realm_context(Some(tenant_id), realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::resources::RealmResourceDetailPage { context, resource_id } },
        }
    }
}

#[component]
pub fn TenantRealmClients(tenant_id: String, realm_id: String) -> Element {
    let context = realm_context(Some(tenant_id), realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::overview::RealmClientsPage { context } },
        }
    }
}

#[component]
pub fn TenantRealmClient(tenant_id: String, realm_id: String, client_id: String) -> Element {
    let context = realm_context(Some(tenant_id), realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::overview::RealmClientDetailPage { context, client_id } },
        }
    }
}

#[component]
pub fn StandaloneRealm(realm_id: String) -> Element {
    let context = realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::overview::RealmOnboardingPage { context } },
        }
    }
}

#[component]
pub fn StandaloneRealmUsers(realm_id: String) -> Element {
    let context = realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::overview::RealmListPage { context, section: crate::features::realm::RealmSection::Users } },
        }
    }
}

#[component]
pub fn StandaloneRealmUser(realm_id: String, realm_user_id: String) -> Element {
    let context = realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::users::RealmUserDetailPage { context, realm_user_id } },
        }
    }
}

#[component]
pub fn StandaloneRealmGroups(realm_id: String) -> Element {
    let context = realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::overview::RealmListPage { context, section: crate::features::realm::RealmSection::Groups } },
        }
    }
}

#[component]
pub fn StandaloneRealmGroup(realm_id: String, group_id: String) -> Element {
    let context = realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::groups::RealmGroupDetailPage { context, group_id } },
        }
    }
}

#[component]
pub fn StandaloneRealmRoles(realm_id: String) -> Element {
    let context = realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::roles::RealmRolesPage { context } },
        }
    }
}

#[component]
pub fn StandaloneRealmResources(realm_id: String) -> Element {
    let context = realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::resources::RealmResourcesPage { context } },
        }
    }
}

#[component]
pub fn StandaloneRealmResource(realm_id: String, resource_id: String) -> Element {
    let context = realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::resources::RealmResourceDetailPage { context, resource_id } },
        }
    }
}

#[component]
pub fn StandaloneRealmClients(realm_id: String) -> Element {
    let context = realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::overview::RealmClientsPage { context } },
        }
    }
}

#[component]
pub fn StandaloneRealmClient(realm_id: String, client_id: String) -> Element {
    let context = realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { crate::components::compositions::LoadingTable { rows: 4 } },
            Some(context) => rsx! { crate::features::realm::overview::RealmClientDetailPage { context, client_id } },
        }
    }
}

#[component]
pub fn Landing() -> Element {
    rsx! {
        main { class: "landing-shell",
            header { class: "landing-header",
                Link { class: "landing-brand", to: Route::Landing {},
                    crate::components::compositions::ProductMark {}
                    span { "Auth360" }
                }
                nav { class: "landing-nav", aria_label: "Primary navigation",
                    a { class: "landing-nav-console", href: "/auth/start?return_to=/tenants", "Log in" }
                    Link { class: "landing-nav-console", to: Route::Signup {}, "Sign up" }
                }
            }
            section { class: "landing-hero",
                div { class: "landing-hero-copy",
                    p { class: "landing-kicker", "Management identities · Tenants · Realms" }
                    h1 { "Administer identity at the right boundary." }
                    p { class: "landing-lede", "Auth360 keeps management Users and Tenant Groups separate from Realm Users and application access." }
                    div { class: "landing-actions",
                        a { class: "landing-button landing-button-primary", href: "/auth/start?return_to=/tenants", "Log in" }
                        Link { class: "landing-button landing-button-secondary", to: Route::Signup {}, "Create a Tenant" }
                    }
                }
            }
        }
    }
}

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
                                label { class: "field", span { "Email" } input { class: "text-input", r#type: "email", autocomplete: "email", required: true, maxlength: 320, value: email, oninput: move |event| email.set(event.value()) } }
                                label { class: "field", span { "Your name" } input { class: "text-input", autocomplete: "name", required: true, maxlength: 200, value: display_name, oninput: move |event| display_name.set(event.value()) } }
                                label { class: "field full", span { "Tenant name" } input { class: "text-input", required: true, maxlength: 200, value: tenant_name, oninput: move |event| tenant_name.set(event.value()) } }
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

#[component]
pub fn NotFound(segments: Vec<String>) -> Element {
    rsx! { crate::components::compositions::ErrorState { message: format!("No console route exists for /{}", segments.join("/")), request_id: None } }
}

#[cfg(test)]
mod tests {
    use super::Route;

    const ROUTES_SOURCE: &str = include_str!("routes.rs");

    #[test]
    fn public_landing_and_management_routes_are_separate() {
        assert_eq!(Route::Landing {}.to_string(), "/");
        assert_eq!(Route::Signup {}.to_string(), "/register");
        assert_eq!(Route::Tenants {}.to_string(), "/tenants");
        assert!(ROUTES_SOURCE.contains("return_to=/tenants"));
    }

    #[test]
    fn standalone_realm_users_is_reachable_without_a_pre_known_realm_user_id() {
        assert_eq!(
            Route::StandaloneRealmUsers {
                realm_id: "r1".into()
            }
            .to_string(),
            "/realm/r1/users"
        );
    }

    #[test]
    fn signup_does_not_persist_password_or_verifier_in_browser_state() {
        let signup = ROUTES_SOURCE
            .split("pub fn Signup()")
            .nth(1)
            .expect("signup route exists");
        assert!(signup.contains("password.set(String::new())"));
        assert!(!signup.contains("localStorage"));
        assert!(!signup.contains("sessionStorage"));
        assert!(!signup.contains("URLSearchParams"));
    }
}
