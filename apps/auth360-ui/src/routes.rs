use std::{fmt, str::FromStr};

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};
use shared::{ResendAccountSignupRequest, SecretInput, StartAccountSignupRequest};
use url::form_urlencoded;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RealmId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClientId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UserId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkspaceUserRouteId(pub String);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CollectionRouteQuery {
    pub search: String,
    pub status: String,
    pub cursor: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuditRouteQuery {
    pub event_type: String,
    pub object_type: String,
    pub object_id: String,
    pub outcome: String,
    pub request_id: String,
    pub trace_id: String,
    pub from: String,
    pub until: String,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AuditEventId(pub String);

fn parse_query(value: &str) -> std::collections::HashMap<String, String> {
    form_urlencoded::parse(value.as_bytes())
        .filter(|(key, value)| key.len() <= 32 && value.len() <= 512)
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

impl From<&str> for CollectionRouteQuery {
    fn from(value: &str) -> Self {
        let mut values = parse_query(value);
        Self {
            search: values.remove("search").unwrap_or_default(),
            status: values.remove("status").unwrap_or_default(),
            cursor: values.remove("cursor").filter(|value| !value.is_empty()),
        }
    }
}

impl fmt::Display for CollectionRouteQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        if !self.search.is_empty() {
            serializer.append_pair("search", &self.search);
        }
        if !self.status.is_empty() {
            serializer.append_pair("status", &self.status);
        }
        if let Some(cursor) = &self.cursor {
            serializer.append_pair("cursor", cursor);
        }
        formatter.write_str(&serializer.finish())
    }
}

impl From<&str> for AuditRouteQuery {
    fn from(value: &str) -> Self {
        let mut values = parse_query(value);
        Self {
            event_type: values.remove("event_type").unwrap_or_default(),
            object_type: values.remove("object_type").unwrap_or_default(),
            object_id: values.remove("object_id").unwrap_or_default(),
            outcome: values.remove("outcome").unwrap_or_default(),
            request_id: values.remove("request_id").unwrap_or_default(),
            trace_id: values.remove("trace_id").unwrap_or_default(),
            from: values.remove("from").unwrap_or_default(),
            until: values.remove("until").unwrap_or_default(),
            cursor: values.remove("cursor").filter(|value| !value.is_empty()),
        }
    }
}

impl fmt::Display for AuditRouteQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        for (name, value) in [
            ("event_type", self.event_type.as_str()),
            ("object_type", self.object_type.as_str()),
            ("object_id", self.object_id.as_str()),
            ("outcome", self.outcome.as_str()),
            ("request_id", self.request_id.as_str()),
            ("trace_id", self.trace_id.as_str()),
            ("from", self.from.as_str()),
            ("until", self.until.as_str()),
        ] {
            if !value.is_empty() {
                serializer.append_pair(name, value);
            }
        }
        if let Some(cursor) = &self.cursor {
            serializer.append_pair("cursor", cursor);
        }
        formatter.write_str(&serializer.finish())
    }
}

impl fmt::Display for RealmId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for RealmId {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with("rlm_") && value.len() <= 128 {
            Ok(Self(value.into()))
        } else {
            Err("invalid realm identifier")
        }
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ClientId {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with("cli_") && value.len() <= 128 {
            Ok(Self(value.into()))
        } else {
            Err("invalid client identifier")
        }
    }
}

impl fmt::Display for ResourceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for UserId {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let suffix = value.strip_prefix("usr_");
        if suffix.is_some_and(|suffix| {
            suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) {
            Ok(Self(value.into()))
        } else {
            Err("invalid User identifier")
        }
    }
}

impl fmt::Display for AuditEventId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for AuditEventId {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with("aev_") && value.len() <= 128 {
            Ok(Self(value.into()))
        } else {
            Err("invalid audit event identifier")
        }
    }
}

impl FromStr for ResourceId {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with("res_") && value.len() <= 128 {
            Ok(Self(value.into()))
        } else {
            Err("invalid resource identifier")
        }
    }
}

impl fmt::Display for WorkspaceUserRouteId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for WorkspaceUserRouteId {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with("wusr_") && value.len() <= 128 {
            Ok(Self(value.into()))
        } else {
            Err("invalid Workspace User identifier")
        }
    }
}

#[derive(Routable, Clone, PartialEq)]
pub enum Route {
    #[route("/login/:interaction")]
    HostedUserLogin { interaction: String },
    #[route("/")]
    Landing {},
    #[route("/signup")]
    Signup {},
    #[route("/signup/verify")]
    SignupVerify {},
    #[layout(crate::AppShell)]
    #[route("/console")]
    Console {},
    #[route("/onboarding")]
    Onboarding {},
    #[route("/realms")]
    Realms {},
    #[route("/users")]
    WorkspaceUsers {},
    #[route("/users/:workspace_user_id")]
    WorkspaceUserDetail {
        workspace_user_id: WorkspaceUserRouteId,
    },
    #[route("/realms/:realm_id")]
    RealmOverview { realm_id: RealmId },
    #[route("/realms/:realm_id/clients?:..query")]
    Clients {
        realm_id: RealmId,
        query: CollectionRouteQuery,
    },
    #[route("/realms/:realm_id/clients/:client_id")]
    ClientDetail {
        realm_id: RealmId,
        client_id: ClientId,
    },
    #[route("/realms/:realm_id/users?:..query")]
    Users {
        realm_id: RealmId,
        query: CollectionRouteQuery,
    },
    #[route("/realms/:realm_id/users/:user_id")]
    UserDetail { realm_id: RealmId, user_id: UserId },
    #[route("/realms/:realm_id/resources")]
    Resources { realm_id: RealmId },
    #[route("/realms/:realm_id/resources/:resource_id")]
    ResourceDetail {
        realm_id: RealmId,
        resource_id: ResourceId,
    },
    #[route("/realms/:realm_id/security/keys")]
    SigningKeys { realm_id: RealmId },
    #[route("/realms/:realm_id/audit?:..query")]
    Audit {
        realm_id: RealmId,
        query: AuditRouteQuery,
    },
    #[route("/realms/:realm_id/audit/:audit_event_id")]
    AuditDetail {
        realm_id: RealmId,
        audit_event_id: AuditEventId,
    },
    #[route("/realms/:realm_id/developer")]
    Developer { realm_id: RealmId },
    #[route("/realms/:realm_id/:..segments")]
    RealmNotFound {
        realm_id: RealmId,
        segments: Vec<String>,
    },
    #[route("/:..segments")]
    NotFound { segments: Vec<String> },
}

#[component]
pub fn HostedUserLogin(interaction: String) -> Element {
    rsx! { crate::features::login::HostedUserLoginPage { interaction } }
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
                    a { href: "#platform", "Platform" }
                    a { href: "#architecture", "Architecture" }
                    a { class: "landing-nav-console", href: "/auth/start?return_to=/console", "Log in" }
                    Link { class: "landing-nav-console", to: Route::Signup {}, "Sign up" }
                }
            }

            section { class: "landing-hero", aria_labelledby: "landing-title",
                div { class: "landing-hero-copy",
                    p { class: "landing-kicker", "Identity · OAuth trust · Audit evidence" }
                    h1 { id: "landing-title", "Build trust into every identity and action." }
                    p { class: "landing-lede", "Auth360 gives engineering and security teams one server-authoritative control plane for realms, users, OAuth clients, protected resources, signing keys, and audit evidence." }
                    div { class: "landing-actions",
                        a { class: "landing-button landing-button-primary", href: "/auth/start?return_to=/console", "Log in" }
                        Link { class: "landing-button landing-button-secondary", to: Route::Signup {}, "Sign up" }
                        a { class: "landing-button landing-button-secondary", href: "#architecture", "See the architecture" }
                    }
                    p { class: "landing-assurance", span { aria_hidden: "true", "●" } " Realm isolation, explicit permissions, and auditable mutations by default." }
                }
                div { class: "landing-visual", aria_label: "Auth360 trust flow",
                    div { class: "landing-visual-header",
                        span { "AUTH360 TRUST PLANE" }
                        span { class: "landing-live", "Server-authoritative" }
                    }
                    div { class: "landing-boundary",
                        p { "CURRENT TRUST BOUNDARY" }
                        strong { "Your realm" }
                        span { "Issuer-owned identities and policy context" }
                    }
                    div { class: "landing-flow", aria_hidden: "true",
                        span { "Identity" }
                        i { "→" }
                        span { "Authority" }
                        i { "→" }
                        span { "Evidence" }
                    }
                    dl { class: "landing-signal-grid",
                        div { dt { "Principals" } dd { "Realm-bound" } }
                        div { dt { "Credentials" } dd { "Lifecycle-safe" } }
                        div { dt { "Mutations" } dd { "Server-owned" } }
                        div { dt { "Audit" } dd { "Traceable" } }
                    }
                }
            }

            section { id: "platform", class: "landing-section", aria_labelledby: "platform-title",
                div { class: "landing-section-heading",
                    p { class: "landing-kicker", "Operational foundation" }
                    h2 { id: "platform-title", "The control plane behind secure products." }
                    p { "Keep trust boundaries explicit and sensitive authority on the server while giving operators a focused, inspectable workflow." }
                }
                div { class: "landing-feature-grid",
                    article {
                        span { class: "landing-feature-index", "01" }
                        h3 { "Realm-scoped identity" }
                        p { "Manage users and application identities without blurring tenant or trust boundaries." }
                    }
                    article {
                        span { class: "landing-feature-index", "02" }
                        h3 { "OAuth application trust" }
                        p { "Register clients, exact redirects, protected resources, scopes, and signing-key lifecycle." }
                    }
                    article {
                        span { class: "landing-feature-index", "03" }
                        h3 { "Operational evidence" }
                        p { "Trace security mutations through bounded, realm-aware audit records and safe public metadata." }
                    }
                }
            }

            section { id: "architecture", class: "landing-architecture", aria_labelledby: "architecture-title",
                div {
                    p { class: "landing-kicker", "Server-authoritative by design" }
                    h2 { id: "architecture-title", "The browser presents. The API decides." }
                }
                ol { class: "landing-architecture-flow",
                    li { strong { "Browser" } span { "Opaque session handle" } }
                    li { strong { "Dioxus BFF" } span { "Credential-safe forwarding" } }
                    li { strong { "Auth360 API" } span { "Domain rules and permissions" } }
                    li { strong { "PostgreSQL" } span { "Durable security state" } }
                }
            }

            footer { class: "landing-footer",
                section { class: "landing-footer-cta", aria_labelledby: "footer-cta-title",
                    div {
                        p { class: "landing-kicker", "Operate with confidence" }
                        h2 { id: "footer-cta-title", "Make every trust boundary explicit." }
                        p { "Bring realm-scoped identity, OAuth application trust, signing keys, and audit evidence into one focused control plane." }
                    }
                    a { class: "landing-button landing-button-primary", href: "/auth/start?return_to=/console", "Log in" }
                }

                div { class: "landing-footer-grid",
                    div { class: "landing-footer-brand",
                        Link { class: "landing-brand", to: Route::Landing {},
                            crate::components::compositions::ProductMark {}
                            span { "Auth360" }
                        }
                        p { "Security infrastructure for teams that need identity, authority, and operational evidence to stay understandable." }
                        span { class: "landing-footer-badge", "Server-authoritative by design" }
                    }
                    nav { class: "landing-footer-nav", aria_label: "Footer navigation",
                        div {
                            h3 { "Explore" }
                            a { href: "#platform", "Platform" }
                            a { href: "#architecture", "Architecture" }
                            a { href: "#landing-title", "Overview" }
                        }
                        div {
                            h3 { "Operate" }
                            a { href: "/auth/start?return_to=/console", "Admin console" }
                            Link { to: Route::Realms {}, "Realms" }
                        }
                    }
                    div { class: "landing-footer-principles",
                        h3 { "Security baseline" }
                        ul {
                            li { "Explicit Realm isolation" }
                            li { "API-enforced permissions" }
                            li { "Auditable mutations" }
                            li { "Browser-minimal credentials" }
                        }
                    }
                }

                div { class: "landing-footer-bottom",
                    span { "Auth360 · Identity and access infrastructure" }
                    span { "Built around explicit boundaries, not ambient trust." }
                    a { href: "#landing-title", aria_label: "Back to the top of the page", "Back to top ↑" }
                }
            }
        }
    }
}

#[component]
pub fn Signup() -> Element {
    let mut email = use_signal(String::new);
    let mut display_name = use_signal(String::new);
    let mut workspace_name = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut submitted = use_signal(|| false);
    let mut submitting = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    rsx! {
        main { class: "landing-shell",
            header { class: "landing-header",
                Link { class: "landing-brand", to: Route::Landing {}, crate::components::compositions::ProductMark {} span { "Auth360" } }
                a { class: "landing-nav-console", href: "/auth/start?return_to=/console", "Log in" }
            }
            section { class: "panel", style: "max-width: 42rem; margin: 4rem auto",
                div { class: "panel-header", h1 { class: "panel-title", "Create your Auth360 workspace" } }
                div { class: "panel-body",
                    if submitted() {
                        h2 { "Check your email" }
                        p { "If the address can be registered, a fresh verification link has been sent. The same message is shown for every address." }
                        button { class: "landing-button landing-button-secondary", onclick: move |_| {
                            let value = email();
                            spawn(async move {
                                let _ = crate::api::server_functions::resend_account_signup(ResendAccountSignupRequest { email: value }).await;
                            });
                        }, "Resend verification" }
                    } else {
                        form { onsubmit: move |event| {
                            event.prevent_default();
                            submitting.set(true);
                            error.set(None);
                            let request = StartAccountSignupRequest {
                                email: email().trim().into(),
                                display_name: display_name().trim().into(),
                                workspace_name: workspace_name().trim().into(),
                                password: SecretInput(password()),
                            };
                            password.set(String::new());
                            spawn(async move {
                                match crate::api::server_functions::start_account_signup(request).await {
                                    Ok(_) => submitted.set(true),
                                    Err(value) => error.set(Some(crate::state::safe_error_message(&value))),
                                }
                                submitting.set(false);
                            });
                        },
                            div { class: "form-grid",
                                label { class: "field", span { "Email" } input { class: "text-input", r#type: "email", autocomplete: "email", required: true, maxlength: 320, value: email, oninput: move |event| email.set(event.value()) } }
                                label { class: "field", span { "Your name" } input { class: "text-input", autocomplete: "name", required: true, maxlength: 200, value: display_name, oninput: move |event| display_name.set(event.value()) } }
                                label { class: "field full", span { "Workspace name" } input { class: "text-input", required: true, maxlength: 200, value: workspace_name, oninput: move |event| workspace_name.set(event.value()) } }
                                label { class: "field full",
                                    span { "Password" }
                                    crate::components::input::PasswordInput {
                                        autocomplete: "new-password",
                                        required: true,
                                        minlength: 12,
                                        maxlength: 1024,
                                        value: password,
                                        oninput: move |event: FormEvent| password.set(event.value())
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
pub fn SignupVerify() -> Element {
    #[allow(unused_mut, unused_variables)]
    let mut token = use_signal(String::new);
    #[allow(unused_mut)]
    let mut status = use_signal(|| "Reading verification link…".to_string());
    #[cfg(all(feature = "web", not(feature = "server")))]
    use_effect(move || {
        spawn(async move {
            let mut eval = document::eval(
                "return new URLSearchParams(window.location.search).get('token') || '';",
            );
            if let Ok(value) = eval.recv::<String>().await
                && !value.is_empty()
            {
                token.set(value.clone());
                match crate::api::server_functions::verify_account_signup(shared::VerifyAccountSignupRequest { token: SecretInput(value) }).await {
                    Ok(_) => {
                        token.set(String::new());
                        status.set("Verified. Opening your workspace…".into());
                        let _ = document::eval("window.location.replace('/onboarding')");
                    }
                    Err(_) => status.set("This verification link is invalid or expired. Request a fresh link from sign up.".into()),
                }
            } else {
                status.set("This verification link is missing its one-time token.".into());
            }
        });
    });
    rsx! {
        main { class: "landing-shell",
            section { class: "panel", style: "max-width: 42rem; margin: 4rem auto",
                div { class: "panel-header", h1 { class: "panel-title", "Verify your account" } }
                div { class: "panel-body", p { "{status}" } Link { to: Route::Signup {}, "Back to sign up" } }
            }
        }
    }
}

#[component]
pub fn Onboarding() -> Element {
    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "Create your first Realm" } p { class: "page-description", "Your workspace is ready. Add its first isolated trust boundary to start managing clients, resources, scopes, users, and audit evidence." } } }
        crate::features::realms::RealmsPage {}
    }
}

#[component]
pub fn WorkspaceUsers() -> Element {
    rsx! { crate::features::workspace_users::WorkspaceUsersPage {} }
}

#[component]
pub fn WorkspaceUserDetail(workspace_user_id: WorkspaceUserRouteId) -> Element {
    rsx! { crate::features::workspace_users::WorkspaceUserDetailPage { workspace_user_id } }
}

#[component]
pub fn Console() -> Element {
    rsx! {
        header { class: "page-header",
            div {
                h1 { class: "page-title", "Auth360 control plane" }
                p { class: "page-description", "Operate realm-scoped identity and OAuth trust from one server-authoritative console." }
            }
        }
        div { class: "metric-grid",
            div { class: "metric",
                div { class: "metric-label", "Trust boundaries" }
                div { class: "metric-value", "Realms" }
                p { class: "field-help", "Keep issuers, identities, clients, and resources explicitly isolated." }
            }
            div { class: "metric",
                div { class: "metric-label", "Authority" }
                div { class: "metric-value", "API owned" }
                p { class: "field-help", "Permissions and security mutations remain enforced by the Auth360 API." }
            }
            div { class: "metric",
                div { class: "metric-label", "Evidence" }
                div { class: "metric-value", "Auditable" }
                p { class: "field-help", "Inspect bounded operational history without exposing secret material." }
            }
        }
        section { class: "panel",
            div { class: "panel-header", h2 { class: "panel-title", "Start with a trust boundary" } }
            div { class: "panel-body",
                p { class: "page-description", style: "margin-top: 0", "Select an existing Realm or create one when your current access permits it. Realm-owned routes keep every subsequent operation bound to that trust boundary." }
                div { class: "landing-actions", style: "margin-top: 1rem",
                    Link { class: "landing-button landing-button-primary", to: Route::Realms {}, "Manage realms" }
                    Link { class: "landing-button landing-button-secondary", to: Route::Landing {}, "Back to Auth360" }
                }
            }
        }
    }
}

#[component]
pub fn RealmOverview(realm_id: RealmId) -> Element {
    rsx! { crate::features::realms::RealmOverviewPage { realm_id } }
}

#[component]
pub fn Realms() -> Element {
    rsx! { crate::features::realms::RealmsPage {} }
}

#[component]
pub fn Clients(realm_id: RealmId, query: CollectionRouteQuery) -> Element {
    rsx! { crate::features::clients::ClientsPage { realm_id, query } }
}

#[component]
pub fn ClientDetail(realm_id: RealmId, client_id: ClientId) -> Element {
    rsx! { crate::features::clients::ClientDetailPage { realm_id, client_id } }
}

#[component]
pub fn Users(realm_id: RealmId, query: CollectionRouteQuery) -> Element {
    rsx! { crate::features::users::UsersPage { realm_id, query } }
}

#[component]
pub fn UserDetail(realm_id: RealmId, user_id: UserId) -> Element {
    rsx! { crate::features::users::UserDetailPage { realm_id, user_id } }
}

#[component]
pub fn Resources(realm_id: RealmId) -> Element {
    rsx! { crate::features::resources::ResourcesPage { realm_id } }
}

#[component]
pub fn ResourceDetail(realm_id: RealmId, resource_id: ResourceId) -> Element {
    rsx! { crate::features::resources::ResourceDetailPage { realm_id, resource_id } }
}

#[component]
pub fn SigningKeys(realm_id: RealmId) -> Element {
    rsx! { crate::features::security::SigningKeysPage { realm_id } }
}

#[component]
pub fn Audit(realm_id: RealmId, query: AuditRouteQuery) -> Element {
    rsx! { crate::features::audit::AuditPage { realm_id, query } }
}

#[component]
pub fn AuditDetail(realm_id: RealmId, audit_event_id: AuditEventId) -> Element {
    rsx! { crate::features::audit::AuditDetailPage { realm_id, audit_event_id } }
}

#[component]
pub fn Developer(realm_id: RealmId) -> Element {
    rsx! { crate::features::developer::DeveloperPage { realm_id } }
}

#[component]
pub fn RealmNotFound(realm_id: RealmId, segments: Vec<String>) -> Element {
    rsx! { crate::components::compositions::UnavailableState { capability: format!("Realm route /{}", segments.join("/")) } }
}

#[component]
pub fn NotFound(segments: Vec<String>) -> Element {
    rsx! { crate::components::compositions::ErrorState { message: format!("No console route exists for /{}", segments.join("/")), request_id: None } }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::{
        AuditRouteQuery, ClientId, CollectionRouteQuery, RealmId, ResourceId, Route, UserId,
    };

    const ROUTES_SOURCE: &str = include_str!("routes.rs");

    #[test]
    fn public_landing_is_distinct_from_the_management_console() {
        assert_eq!(Route::Landing {}.to_string(), "/");
        assert_eq!(Route::Signup {}.to_string(), "/signup");
        assert_eq!(Route::SignupVerify {}.to_string(), "/signup/verify");
        assert_eq!(Route::Console {}.to_string(), "/console");

        let landing = ROUTES_SOURCE
            .split("pub fn Landing()")
            .nth(1)
            .and_then(|source| source.split("pub fn Signup()").next())
            .expect("landing and console components remain distinct");
        assert!(landing.contains("Log in"));
        assert!(landing.contains("Sign up"));
        assert!(landing.contains("/auth/start?return_to=/console"));
        assert!(landing.contains("Route::Signup"));
        assert!(landing.contains("Footer navigation"));
        assert!(landing.contains("Back to top"));
        assert!(!landing.contains("use_server_future"));
        assert!(!landing.contains("server_functions"));
    }

    #[test]
    fn signup_keeps_password_and_verification_token_out_of_persistent_browser_state() {
        let signup = ROUTES_SOURCE
            .split("pub fn Signup()")
            .nth(1)
            .and_then(|source| source.split("pub fn SignupVerify()").next())
            .unwrap();
        assert!(signup.contains("PasswordInput"));
        assert!(signup.contains("password.set(String::new())"));
        assert!(!signup.contains("localStorage"));
        assert!(!signup.contains("sessionStorage"));

        let verify = ROUTES_SOURCE
            .split("pub fn SignupVerify()")
            .nth(1)
            .and_then(|source| source.split("pub fn Onboarding()").next())
            .unwrap();
        assert!(verify.contains("URLSearchParams(window.location.search)"));
        assert!(verify.contains("token.set(String::new())"));
        assert!(!verify.contains("localStorage"));
        assert!(!verify.contains("sessionStorage"));
    }

    #[test]
    fn typed_ids_reject_cross_entity_and_malformed_route_values() {
        assert!(RealmId::from_str("rlm_example").is_ok());
        assert!(RealmId::from_str("cli_example").is_err());
        assert!(ClientId::from_str("cli_example").is_ok());
        assert!(ResourceId::from_str("res_example").is_ok());
        assert!(UserId::from_str("usr_0123456789abcdef0123456789abcdef").is_ok());
        assert!(UserId::from_str("opr_0123456789abcdef0123456789abcdef").is_err());
    }

    #[test]
    fn realm_context_is_preserved_in_canonical_links() {
        let route = Route::ClientDetail {
            realm_id: RealmId("rlm_example".into()),
            client_id: ClientId("cli_example".into()),
        };
        assert_eq!(route.to_string(), "/realms/rlm_example/clients/cli_example");
        let user = Route::UserDetail {
            realm_id: RealmId("rlm_example".into()),
            user_id: UserId("usr_0123456789abcdef0123456789abcdef".into()),
        };
        assert_eq!(
            user.to_string(),
            "/realms/rlm_example/users/usr_0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn collection_queries_round_trip_only_supported_fields() {
        let query = CollectionRouteQuery::from("search=Agent+App&status=active&ignored=secret");
        assert_eq!(query.search, "Agent App");
        assert_eq!(query.status, "active");
        assert_eq!(query.to_string(), "search=Agent+App&status=active");

        let audit = AuditRouteQuery::from("event_type=realm.created&outcome=success");
        assert_eq!(audit.event_type, "realm.created");
        assert_eq!(
            audit.to_string(),
            "event_type=realm.created&outcome=success"
        );
    }

    #[test]
    fn deep_linked_filter_state_is_restored_for_every_supported_audit_field() {
        let canonical = "event_type=client.created&object_type=client&object_id=cli_1\
&outcome=success&request_id=req_1&trace_id=trc_1&from=2026-01-01T00%3A00%3A00Z\
&until=2026-02-01T00%3A00%3A00Z&cursor=opaque";
        let restored = AuditRouteQuery::from(canonical);

        assert_eq!(restored.object_id, "cli_1");
        assert_eq!(restored.from, "2026-01-01T00:00:00Z");
        assert_eq!(restored.cursor.as_deref(), Some("opaque"));
        assert_eq!(restored.to_string(), canonical);
        assert_eq!(
            AuditRouteQuery::from(restored.to_string().as_str()),
            restored
        );
    }

    #[test]
    fn unsupported_and_oversized_query_values_never_reach_the_management_api() {
        // An unmodelled filter must not survive the round trip as if it were honoured.
        let injected = CollectionRouteQuery::from("search=app&realm_id=rlm_other&limit=10000");
        assert_eq!(injected.search, "app");
        assert_eq!(injected.to_string(), "search=app");

        let oversized = format!("search={}", "a".repeat(513));
        assert!(
            CollectionRouteQuery::from(oversized.as_str())
                .search
                .is_empty()
        );

        let empty_cursor = CollectionRouteQuery::from("cursor=");
        assert_eq!(empty_cursor.cursor, None);
    }
}
