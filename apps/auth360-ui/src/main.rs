mod api;
mod auth;
mod components;
mod features;
mod routes;
mod state;

use api::server_functions::{
    get_account_context, get_capabilities, list_realms, select_account_workspace,
};
use components::{
    button::Button,
    compositions::{DestructiveAction, DestructiveActionDialog, ProductMark, StatusBadge},
};
use dioxus::prelude::*;
use routes::{AuditRouteQuery, CollectionRouteQuery, RealmId, Route};
use shared::{
    CollectionQuery, ConsoleCapability, ConsolePermission, ManagementTarget, SelectWorkspaceRequest,
};
use state::{
    CapabilityContext, DirtyStateContext, NotificationContext, RealmContext, RealmDirectoryContext,
    WorkspaceStateContext,
};

fn main() {
    #[cfg(all(feature = "server", debug_assertions))]
    load_development_env();

    #[cfg(all(not(feature = "server"), any(feature = "desktop", feature = "mobile")))]
    dioxus::fullstack::set_server_url(option_env!("SERVER_URL").unwrap_or("http://localhost:3000"));

    #[cfg(feature = "server")]
    dioxus::serve(|| async move { Ok(secure_server::router(dioxus::server::router(App))) });

    #[cfg(not(feature = "server"))]
    dioxus::launch(App);
}

#[cfg(all(feature = "server", debug_assertions))]
fn load_development_env() {
    let _ = dotenvy::dotenv()
        .map(|_| ())
        .or_else(|_| dotenvy::from_path(concat!(env!("CARGO_MANIFEST_DIR"), "/.env")));
}

#[cfg(feature = "server")]
mod secure_server {
    use axum::{
        Router,
        extract::DefaultBodyLimit,
        http::{HeaderName, HeaderValue, Method, Request, StatusCode, header},
        middleware::{self, Next},
        response::Response,
    };
    use tower_http::set_header::SetResponseHeaderLayer;

    // Dioxus `document::eval` and the official Dioxus Components interaction
    // primitives currently execute bundled scripts through `new Function`.
    // CSP therefore requires generic `unsafe-eval` in addition to the narrower
    // WebAssembly directive. Script origins remain restricted to this origin.
    const PRODUCTION_CSP: &str = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'";
    const DEVELOPMENT_CSP: &str = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'";

    fn content_security_policy() -> &'static str {
        if cfg!(debug_assertions) {
            // `dx serve` injects a development-only rebuild toast that imports Inter
            // from Google Fonts. Release builds keep all style and font sources local.
            DEVELOPMENT_CSP
        } else {
            PRODUCTION_CSP
        }
    }

    pub fn router(router: Router) -> Router {
        crate::auth::server::router(router)
            .layer(middleware::from_fn(require_same_origin_mutation))
            .layer(DefaultBodyLimit::max(1024 * 1024))
            .layer(SetResponseHeaderLayer::overriding(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(content_security_policy()),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                header::X_FRAME_OPTIONS,
                HeaderValue::from_static("DENY"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                HeaderName::from_static("permissions-policy"),
                HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
            ))
    }

    async fn require_same_origin_mutation(
        request: Request<axum::body::Body>,
        next: Next,
    ) -> Result<Response, StatusCode> {
        if matches!(
            *request.method(),
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        ) {
            let fetch_site = request
                .headers()
                .get("sec-fetch-site")
                .and_then(|value| value.to_str().ok());
            if fetch_site == Some("cross-site") {
                return Err(StatusCode::FORBIDDEN);
            }

            // Browsers set this forbidden request header from their computed
            // request context. It remains accurate when `dx serve` or another
            // trusted reverse proxy rewrites the inner Host header.
            if fetch_site != Some("same-origin")
                && let Some(origin) = request.headers().get(header::ORIGIN)
            {
                let origin = origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
                let host = request
                    .headers()
                    .get(header::HOST)
                    .and_then(|value| value.to_str().ok())
                    .ok_or(StatusCode::FORBIDDEN)?;
                let matches_host = origin
                    .strip_prefix("https://")
                    .or_else(|| origin.strip_prefix("http://"))
                    .is_some_and(|authority| authority == host);
                if !matches_host {
                    return Err(StatusCode::FORBIDDEN);
                }
            }
        }
        Ok(next.run(request).await)
    }

    #[cfg(test)]
    mod tests {
        use super::{DEVELOPMENT_CSP, PRODUCTION_CSP, require_same_origin_mutation};
        use axum::{
            Router,
            body::Body,
            http::{Request, StatusCode},
            middleware,
            routing::post,
        };
        use tower::ServiceExt;

        #[tokio::test]
        async fn cross_site_mutations_fail_closed() {
            let app = Router::new()
                .route("/mutation", post(|| async { StatusCode::NO_CONTENT }))
                .layer(middleware::from_fn(require_same_origin_mutation));
            let response = app
                .oneshot(
                    Request::post("/mutation")
                        .header("host", "console.example")
                        .header("origin", "https://attacker.example")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }

        #[tokio::test]
        async fn same_origin_mutations_reach_the_handler() {
            let app = Router::new()
                .route("/mutation", post(|| async { StatusCode::NO_CONTENT }))
                .layer(middleware::from_fn(require_same_origin_mutation));
            let response = app
                .oneshot(
                    Request::post("/mutation")
                        .header("host", "127.0.0.1:3000")
                        .header("origin", "http://127.0.0.1:3000")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }

        #[tokio::test]
        async fn browser_same_origin_survives_reverse_proxy_host_rewrite() {
            let app = Router::new()
                .route("/mutation", post(|| async { StatusCode::NO_CONTENT }))
                .layer(middleware::from_fn(require_same_origin_mutation));
            let response = app
                .oneshot(
                    Request::post("/mutation")
                        .header("host", "127.0.0.1:49152")
                        .header("origin", "http://127.0.0.1:3000")
                        .header("sec-fetch-site", "same-origin")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }

        #[test]
        fn csp_allows_dioxus_runtime_and_wasm_evaluation() {
            for policy in [PRODUCTION_CSP, DEVELOPMENT_CSP] {
                assert!(policy.contains("'wasm-unsafe-eval'"));
                assert!(policy.contains("script-src 'self' 'unsafe-inline' 'unsafe-eval'"));
            }
        }

        #[test]
        fn external_fonts_are_development_only() {
            assert!(DEVELOPMENT_CSP.contains("https://fonts.googleapis.com"));
            assert!(DEVELOPMENT_CSP.contains("https://fonts.gstatic.com"));
            assert!(!PRODUCTION_CSP.contains("https://fonts.googleapis.com"));
            assert!(!PRODUCTION_CSP.contains("https://fonts.gstatic.com"));
        }
    }
}

#[component]
fn App() -> Element {
    rsx! {
        document::Title { "Auth360 Admin Console" }
        document::Meta { name: "description", content: "Realm-aware security control plane for Auth360" }
        document::Link { rel: "icon", r#type: "image/x-icon", href: asset!("/assets/favicon.ico") }
        document::Link { rel: "icon", r#type: "image/png", sizes: "32x32", href: asset!("/assets/web/favicon-32x32.png") }
        document::Link { rel: "icon", r#type: "image/png", sizes: "16x16", href: asset!("/assets/web/favicon-16x16.png") }
        document::Link { rel: "icon", r#type: "image/png", sizes: "192x192", href: asset!("/assets/web/android-chrome-192x192.png") }
        document::Link { rel: "icon", r#type: "image/png", sizes: "512x512", href: asset!("/assets/web/android-chrome-512x512.png") }
        document::Link { rel: "apple-touch-icon", sizes: "180x180", href: asset!("/assets/web/apple-touch-icon.png") }
        document::Stylesheet { href: asset!("/assets/dx-components-theme.css") }
        document::Stylesheet { href: asset!("/assets/main.css") }
        Router::<Route> {}
    }
}

#[component]
fn AppShell() -> Element {
    let mut mobile_open = use_signal(|| false);
    let account = use_server_future(get_account_context)?;
    let capabilities = use_server_future(get_capabilities)?;
    let mut realms = use_server_future(|| {
        list_realms(CollectionQuery {
            limit: Some(100),
            ..Default::default()
        })
    })?;
    let current = use_route::<Route>();
    let navigator = use_navigator();
    let realm_id = route_realm(&current);
    let selected_realm_id = realm_id.clone().unwrap_or_default();
    let mut realm_context = use_signal(|| realm_id.clone().map(RealmId));
    let mut capability_context = use_signal(Vec::new);
    let mut workspace_context = use_signal(|| None);
    let notification_context = use_signal(Vec::new);
    let mut dirty_context = use_signal(|| false);
    let mut pending_realm = use_signal(|| None::<String>);
    // Captured while the dialog is open: confirming closes it, and the close
    // handler clears the signal before the confirm handler would read it.
    let switching_to = pending_realm();
    let refresh_realms = use_callback(move |()| realms.restart());
    use_context_provider(|| RealmContext(realm_context));
    use_context_provider(|| RealmDirectoryContext(refresh_realms));
    use_context_provider(|| CapabilityContext(capability_context));
    use_context_provider(|| WorkspaceStateContext(workspace_context));
    use_context_provider(|| NotificationContext(notification_context));
    use_context_provider(|| DirtyStateContext(dirty_context));
    use_effect({
        let next_realm = realm_id.clone().map(RealmId);
        move || realm_context.set(next_realm.clone())
    });
    use_effect(move || {
        let next = capabilities()
            .and_then(Result::ok)
            .map(|manifest| manifest.capabilities)
            .unwrap_or_default();
        capability_context.set(next);
    });
    use_effect(move || {
        workspace_context.set(account().and_then(Result::ok));
    });
    let account_value = account().and_then(Result::ok);
    let realm_page = realms().and_then(Result::ok);
    let onboarding_needed = account_value.as_ref().is_some_and(|context| {
        context.workspaces.iter().any(|membership| {
            membership.user.membership_role == shared::WorkspaceMembershipRole::Owner
        })
    }) && realm_page
        .as_ref()
        .is_some_and(|page| page.items.is_empty());
    let already_onboarding = matches!(current, Route::Onboarding {});
    use_effect(move || {
        if onboarding_needed && !already_onboarding {
            navigator.replace(Route::Onboarding {});
        }
    });
    let selected_realm_name = realm_page
        .clone()
        .and_then(|page| {
            page.items
                .into_iter()
                .find(|realm| Some(&realm.id) == realm_id.as_ref())
        })
        .map(|realm| realm.name);
    let realm_name = selected_realm_name
        .clone()
        .unwrap_or_else(|| realm_id.clone().unwrap_or_else(|| "All realms".into()));
    let supports = |capability| {
        capabilities()
            .and_then(Result::ok)
            .is_some_and(|manifest| manifest.supports(capability))
    };
    let permits = |permission, realm_id: Option<&str>| {
        account_value.as_ref().is_some_and(|context| {
            context.selected_workspace.as_ref().is_some_and(|selected| {
                selected.permissions.contains(&permission)
                    || realm_id.is_some_and(|realm_id| {
                        selected.targets.iter().any(|access| {
                            matches!(&access.target, ManagementTarget::Realm { realm_id: target } if target == realm_id)
                                && access.permissions.contains(&permission)
                        })
                    })
            })
        })
    };
    let account_name = account_value
        .as_ref()
        .map(|context| context.account.display_name.clone())
        .unwrap_or_else(|| "Sign in required".into());
    let account_initial = account_name.chars().next().unwrap_or('?').to_string();
    let access_label = account_value
        .as_ref()
        .map(|_| "Account session")
        .unwrap_or("Unauthenticated");
    let auth_control = auth_control(account_value.is_some());
    let workspace_memberships = account_value
        .as_ref()
        .map(|context| context.workspaces.clone())
        .unwrap_or_default();
    let selected_workspace_id = account_value
        .as_ref()
        .and_then(|context| context.selected_workspace.as_ref())
        .map(|selected| selected.workspace.id.0.clone())
        .unwrap_or_default();
    let selected_workspace_name = account_value
        .as_ref()
        .and_then(|context| context.selected_workspace.as_ref())
        .map(|selected| selected.workspace.name.clone())
        .unwrap_or_else(|| "No workspace selected".into());
    let breadcrumb = context_breadcrumb(
        account_value
            .as_ref()
            .and_then(|context| context.selected_workspace.as_ref())
            .map(|selected| selected.workspace.name.as_str()),
        selected_realm_name.as_deref(),
    );

    rsx! {
        div { class: "app-shell",
            DestructiveActionDialog {
                action: switching_to.clone().map(|target_realm| DestructiveAction {
                    title: "Discard unsaved changes?".to_string(),
                    realm: realm_name.clone(),
                    environment: "development".to_string(),
                    target_id: target_realm,
                    consequence: "Switching trust boundaries discards the current form state. No mutation has been submitted.".to_string(),
                    confirm_label: "Discard and switch".to_string(),
                }),
                on_open_change: move |open: bool| if !open { pending_realm.set(None) },
                on_confirm: move |_| {
                    if let Some(target_realm) = switching_to.clone() {
                        dirty_context.set(false);
                        pending_realm.set(None);
                        navigator.push(realm_route(&target_realm));
                        mobile_open.set(false);
                    }
                },
            }
            if mobile_open() {
                button { class: "mobile-backdrop", aria_label: "Close navigation", onclick: move |_| mobile_open.set(false) }
            }
            aside { class: "sidebar", "data-open": mobile_open(),
                Link { class: "brand", to: Route::Console {}, onclick: move |_| mobile_open.set(false),
                    ProductMark {}
                    span { class: "brand-copy", strong { "Auth360" } span { "Security control plane" } }
                }
                div { class: "realm-context",
                    p { class: "realm-context-label", "Current workspace" }
                    div { class: "realm-context-value", "{selected_workspace_name}" }
                    if !workspace_memberships.is_empty() {
                        label { class: "field", style: "margin-top: .55rem",
                            span { class: "field-help", "Switch workspace" }
                            select {
                                class: "select-input",
                                aria_label: "Selected workspace",
                                value: selected_workspace_id.clone(),
                                onchange: move |event| {
                                    let workspace_id = event.value();
                                    spawn(async move {
                                        if select_account_workspace(SelectWorkspaceRequest { workspace_id: shared::WorkspaceId(workspace_id) }).await.is_ok() {
                                            let _ = document::eval("window.location.replace('/console')");
                                        }
                                    });
                                },
                                for membership in workspace_memberships.clone() {
                                    option {
                                        key: "{membership.workspace.id}",
                                        value: "{membership.workspace.id}",
                                        selected: membership.workspace.id.as_ref() == selected_workspace_id,
                                        "{membership.workspace.name}"
                                    }
                                }
                            }
                        }
                    }
                    if let Some(page) = realm_page.clone() {
                        label { class: "field", style: "margin-top: .55rem",
                            span { class: "field-help", "Selected realm" }
                            select {
                                key: "{selected_realm_id}",
                                class: "select-input",
                                aria_label: "Selected Realm: {realm_name}",
                                value: selected_realm_id.clone(),
                                onchange: move |event| match realm_switch(dirty_context(), event.value()) {
                                    RealmSwitch::Confirm(target) => pending_realm.set(Some(target)),
                                    RealmSwitch::Navigate(target) => {
                                        navigator.push(realm_route(&target));
                                        mobile_open.set(false);
                                    }
                                },
                                option {
                                    value: "",
                                    selected: realm_option_selected(realm_id.as_deref(), ""),
                                    "All realms"
                                }
                                for realm in page.items {
                                    option {
                                        key: "{realm.id}",
                                        value: "{realm.id}",
                                        selected: realm_option_selected(realm_id.as_deref(), &realm.id),
                                        "{realm.name}"
                                    }
                                }
                            }
                        }
                    }
                    div { class: "environment-badge", span { class: "environment-dot" } "{access_label}" }
                }
                nav { class: "nav", aria_label: "Console navigation",
                    if permits(ConsolePermission::RealmRead, None) || permits(ConsolePermission::UserRead, None) {
                        NavGroup { title: "Workspace", links: vec![("Realms".into(), Route::Realms {}), ("Users".into(), Route::WorkspaceUsers {}), ("Groups".into(), Route::WorkspaceGroups {}), ("Resource sets".into(), Route::ResourceSets {})] }
                    }
                    if let Some(realm_id) = realm_id.clone() {
                        if permits(ConsolePermission::RealmRead, Some(&realm_id)) { NavGroup { title: "Realm", links: vec![("Overview".into(), Route::RealmOverview { realm_id: RealmId(realm_id.clone()) })] } }
                        if permits(ConsolePermission::ClientRead, Some(&realm_id)) { NavGroup { title: "Applications", links: vec![("OAuth Clients".into(), Route::Clients { realm_id: RealmId(realm_id.clone()), query: CollectionRouteQuery::default() })] } }
                        if permits(ConsolePermission::ResourceRead, Some(&realm_id)) { NavGroup { title: "Resources", links: vec![("Resource Servers".into(), Route::Resources { realm_id: RealmId(realm_id.clone()) })] } }
                        if permits(ConsolePermission::KeysRead, Some(&realm_id)) { NavGroup { title: "Security", links: vec![("Signing Keys".into(), Route::SigningKeys { realm_id: RealmId(realm_id.clone()) })] } }
                        if permits(ConsolePermission::AuditRead, Some(&realm_id)) { NavGroup { title: "Observability", links: vec![("Audit Log".into(), Route::Audit { realm_id: RealmId(realm_id.clone()), query: AuditRouteQuery::default() })] } }
                        if permits(ConsolePermission::RealmRead, Some(&realm_id)) { NavGroup { title: "Developer", links: vec![("Metadata & JWKS".into(), Route::Developer { realm_id: RealmId(realm_id.clone()) })] } }
                        if !supports(ConsoleCapability::UserRead) || !permits(ConsolePermission::UserRead, Some(&realm_id)) { UnavailableNav { title: "Identities", items: vec!["Users", "Agents", "Services", "Workloads"] } } else { UnavailableNav { title: "Future identities", items: vec!["Agents", "Services", "Workloads"] } }
                        UnavailableNav { title: "Authorization", items: vec!["Roles", "Grants", "Policies", "Explorer"] }
                        UnavailableNav { title: "Agent Access", items: vec!["Delegations", "Approvals", "Executions"] }
                    }
                }
            }
            main { class: "app-main",
                header { class: "topbar",
                    div { class: "topbar-actions",
                        Button { class: "mobile-nav-toggle", aria_label: "Open navigation", onclick: move |_| mobile_open.set(true), "Menu" }
                        span { class: "breadcrumb", "{breadcrumb}" }
                    }
                    div { class: "account-menu",
                        StatusBadge { label: if supports(ConsoleCapability::RealmManagement) { "Kernel connected".to_string() } else { "Unavailable".to_string() }, tone: if supports(ConsoleCapability::RealmManagement) { "success".to_string() } else { "danger".to_string() } }
                        span { class: "account-avatar", "{account_initial}" }
                        span { class: "account-copy", "{account_name}" }
                        if auth_control == AuthControl::SignOut {
                            a { class: "nav-link", href: "/logout", "Sign out" }
                        } else if auth_control == AuthControl::SignIn {
                            a { class: "nav-link", href: "/auth/start?return_to=/console", "Sign in" }
                        } else if auth_control == AuthControl::LeaveConsole {
                            a { class: "nav-link", href: "/", "Leave console" }
                        }
                    }
                }
                div { class: "content", Outlet::<Route> {} }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthControl {
    LeaveConsole,
    SignIn,
    SignOut,
}

fn auth_control(authenticated: bool) -> AuthControl {
    if authenticated {
        AuthControl::SignOut
    } else {
        AuthControl::SignIn
    }
}

fn context_breadcrumb(workspace: Option<&str>, realm: Option<&str>) -> String {
    [Some("Auth360"), workspace, realm]
        .into_iter()
        .flatten()
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join(" / ")
}

#[component]
fn NavGroup(title: String, links: Vec<(String, Route)>) -> Element {
    rsx! {
        section { class: "nav-group",
            h2 { class: "nav-group-title", "{title}" }
            ul { class: "nav-list", for (label, route) in links { li { Link { class: "nav-link", to: route, "{label}" } } } }
        }
    }
}

#[component]
fn UnavailableNav(title: String, items: Vec<&'static str>) -> Element {
    rsx! {
        section { class: "nav-group",
            h2 { class: "nav-group-title", "{title}" }
            ul { class: "nav-list",
                for item in items {
                    li {
                        span { class: "nav-link", "data-unavailable": "true", aria_disabled: "true",
                            "{item}"
                            span { class: "nav-meta", "Unavailable" }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RealmSwitch {
    /// The trust boundary can change immediately.
    Navigate(String),
    /// An unsaved form owns the current realm, so the User confirms first.
    Confirm(String),
}

/// A realm switch changes the target of every subsequent read and mutation, so a
/// dirty form is never carried across the boundary without an explicit decision.
fn realm_switch(dirty: bool, target: String) -> RealmSwitch {
    if dirty {
        RealmSwitch::Confirm(target)
    } else {
        RealmSwitch::Navigate(target)
    }
}

fn realm_route(target: &str) -> Route {
    if target.starts_with("rlm_") {
        Route::RealmOverview {
            realm_id: RealmId(target.to_owned()),
        }
    } else {
        Route::Realms {}
    }
}

fn realm_option_selected(current: Option<&str>, option: &str) -> bool {
    current.unwrap_or_default() == option
}

fn route_realm(route: &Route) -> Option<String> {
    match route {
        Route::RealmOverview { realm_id }
        | Route::Clients { realm_id, .. }
        | Route::ClientDetail { realm_id, .. }
        | Route::Resources { realm_id }
        | Route::ResourceDetail { realm_id, .. }
        | Route::SigningKeys { realm_id }
        | Route::Audit { realm_id, .. }
        | Route::AuditDetail { realm_id, .. }
        | Route::Developer { realm_id }
        | Route::RealmNotFound { realm_id, .. } => Some(realm_id.0.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod shell_tests {
    use super::{
        AuthControl, RealmSwitch, auth_control, context_breadcrumb, realm_option_selected,
        realm_route, realm_switch, route_realm,
    };
    use crate::routes::{
        AuditEventId, AuditRouteQuery, ClientId, CollectionRouteQuery, RealmId, ResourceId, Route,
    };
    const STYLESHEET: &str = include_str!("../assets/main.css");

    fn realm() -> RealmId {
        RealmId("rlm_example".into())
    }

    #[test]
    fn authentication_actions_match_the_actual_access_state() {
        assert_eq!(auth_control(true), AuthControl::SignOut);
        assert_eq!(auth_control(false), AuthControl::SignIn);
    }

    #[test]
    fn context_breadcrumb_distinguishes_workspace_and_realm() {
        assert_eq!(
            context_breadcrumb(Some("Awwwkshay"), Some("DTS GTM")),
            "Auth360 / Awwwkshay / DTS GTM"
        );
        assert_eq!(
            context_breadcrumb(Some("Awwwkshay"), None),
            "Auth360 / Awwwkshay"
        );
        assert_eq!(context_breadcrumb(None, None), "Auth360");
    }

    #[test]
    fn every_realm_owned_route_supplies_its_realm_for_cache_keys_and_links() {
        let realm_routes = [
            Route::RealmOverview { realm_id: realm() },
            Route::Clients {
                realm_id: realm(),
                query: CollectionRouteQuery::default(),
            },
            Route::ClientDetail {
                realm_id: realm(),
                client_id: ClientId("cli_example".into()),
            },
            Route::Resources { realm_id: realm() },
            Route::ResourceDetail {
                realm_id: realm(),
                resource_id: ResourceId("res_example".into()),
            },
            Route::SigningKeys { realm_id: realm() },
            Route::Audit {
                realm_id: realm(),
                query: AuditRouteQuery::default(),
            },
            Route::AuditDetail {
                realm_id: realm(),
                audit_event_id: AuditEventId("aev_example".into()),
            },
            Route::Developer { realm_id: realm() },
            Route::RealmNotFound {
                realm_id: realm(),
                segments: vec!["users".into()],
            },
        ];
        for route in realm_routes {
            assert_eq!(
                route_realm(&route).as_deref(),
                Some("rlm_example"),
                "{route} must carry its realm"
            );
        }

        assert_eq!(route_realm(&Route::Landing {}), None);
        assert_eq!(route_realm(&Route::Console {}), None);
        assert_eq!(route_realm(&Route::Realms {}), None);
        assert_eq!(
            route_realm(&Route::NotFound {
                segments: vec!["nope".into()]
            }),
            None
        );
    }

    #[test]
    fn realm_switching_navigates_to_a_typed_route_instead_of_mutating_ambient_state() {
        assert_eq!(
            realm_switch(false, "rlm_other".into()),
            RealmSwitch::Navigate("rlm_other".into())
        );
        assert!(matches!(
            realm_route("rlm_other"),
            Route::RealmOverview { realm_id } if realm_id.0 == "rlm_other"
        ));
        // The "Platform" option and any unparseable value fall back to the platform
        // scope rather than fabricating a realm-owned route.
        assert!(matches!(realm_route(""), Route::Realms {}));
        assert!(matches!(realm_route("not-a-realm-id"), Route::Realms {}));
    }

    #[test]
    fn realm_selector_marks_the_route_realm_instead_of_falling_back_to_platform() {
        assert!(realm_option_selected(Some("rlm_selected"), "rlm_selected"));
        assert!(!realm_option_selected(Some("rlm_selected"), ""));
        assert!(!realm_option_selected(Some("rlm_selected"), "rlm_other"));
        assert!(realm_option_selected(None, ""));
    }

    #[test]
    fn a_dirty_form_defers_the_realm_switch_to_an_explicit_confirmation() {
        assert_eq!(
            realm_switch(true, "rlm_other".into()),
            RealmSwitch::Confirm("rlm_other".into()),
            "a dirty form must not switch trust boundaries silently"
        );
    }

    #[test]
    fn critical_operations_stay_reachable_on_small_screens() {
        let small_screen = STYLESHEET
            .split("@media (max-width: 42rem)")
            .nth(1)
            .expect("the console defines a small-screen breakpoint");

        // Navigation collapses behind a labelled toggle rather than disappearing.
        assert!(STYLESHEET.contains(".mobile-nav-toggle { display: none; }"));
        assert!(STYLESHEET.contains(".mobile-nav-toggle { display: inline-flex; }"));

        // Dense tables scroll inside their wrapper instead of clipping revocation controls.
        assert!(STYLESHEET.contains(".table-wrap { overflow-x: auto; }"));

        for critical in [
            ".page-actions",
            ".form-actions",
            ".pagination",
            ".table-wrap",
            ".data-table",
        ] {
            assert!(
                !small_screen.contains(&format!("{critical} {{ display: none")),
                "{critical} must remain usable on small screens"
            );
        }

        assert!(STYLESHEET.contains("@media (prefers-reduced-motion: reduce)"));
        assert!(STYLESHEET.contains(":focus-visible"));
    }

    /// Console inputs carry `.text-input` and selects `.select-input`. A control without them gets
    /// browser defaults — different height, border, and background from every other field on the
    /// page — which is how the Groups form shipped visibly inconsistent while every test passed.
    #[test]
    fn every_form_control_uses_the_console_input_classes() {
        const FEATURES: [(&str, &str); 6] = [
            ("groups", include_str!("features/groups.rs")),
            ("realms", include_str!("features/realms/mod.rs")),
            ("clients", include_str!("features/clients/mod.rs")),
            ("resources", include_str!("features/resources/mod.rs")),
            ("access", include_str!("features/access.rs")),
            (
                "workspace_users",
                include_str!("features/workspace_users.rs"),
            ),
        ];

        fn element_starts(source: &str, element: &str) -> usize {
            let needle = format!("{element} {{");
            source
                .match_indices(&needle)
                .filter(|(index, _)| {
                    *index == 0
                        || !source[..*index]
                            .chars()
                            .next_back()
                            .is_some_and(|c| c.is_alphanumeric() || c == '_')
                })
                .count()
        }

        for (feature, source) in FEATURES {
            let inputs = element_starts(source, "input");
            // Checkboxes and radios live in .checkbox-field and are styled as controls, not text
            // fields, so they are counted as already conforming.
            let classed = source.matches("input { class: \"text-input").count()
                + source.matches("input { class: \"password-input").count()
                + source.matches("input { r#type: \"hidden").count()
                + source.matches("input { r#type: \"checkbox").count()
                + source.matches("input { r#type: \"radio").count();
            assert!(
                classed >= inputs,
                "{feature} renders {} input(s) without a console input class",
                inputs.saturating_sub(classed)
            );

            let selects = element_starts(source, "select");
            let classed_selects = source.matches("select { class: \"select-input").count();
            assert!(
                classed_selects >= selects,
                "{feature} renders {} select(s) without .select-input",
                selects.saturating_sub(classed_selects)
            );
        }
    }

    /// A `.form-grid` cell stretches to the tallest column, and `.field` is itself a grid — so
    /// without `align-content: start` the shorter column distributes its spare height across its
    /// rows, pushing its input down and inflating it. Two inputs on one row then visibly fail to
    /// line up whenever one has help text and the other does not.
    #[test]
    fn form_fields_align_to_the_top_of_their_row() {
        assert!(
            STYLESHEET.contains(".field { display: grid; align-content: start; gap: .38rem; }")
        );
        assert!(STYLESHEET.contains(".form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem; }"));
    }

    /// Realm and OAuth Client detail are the widest console pages: long identifiers, issuer URLs,
    /// JSON inspectors, and dense tables all land there. They must share one gutter, one section
    /// gap, and one panel rhythm, and must not push the page sideways at narrow widths.
    #[test]
    fn realm_and_client_detail_share_one_responsive_layout_without_overflow() {
        const DETAIL_PAGES: [(&str, &str); 2] = [
            ("realms", include_str!("features/realms/mod.rs")),
            ("clients", include_str!("features/clients/mod.rs")),
        ];

        // Both pages opt into the shared detail container rather than spacing themselves.
        for (feature, source) in DETAIL_PAGES {
            assert!(
                source.contains(r#"class: "management-detail""#),
                "{feature} detail must use the shared .management-detail container"
            );
        }

        // One responsive outer gutter and one section gap, defined once.
        assert!(STYLESHEET.contains(
            ".content { width: min(100%, 92rem); margin: 0 auto; padding: clamp(1rem, 3vw, 2rem); }"
        ));
        assert!(STYLESHEET.contains(
            ".management-detail { display: grid; min-width: 0; gap: clamp(1rem, 2vw, 1.4rem); }"
        ));

        // A grid item defaults to min-width:auto, which lets wide content push the page sideways.
        // These two declarations are what actually prevent horizontal overflow.
        assert!(STYLESHEET.contains(".app-main { min-width: 0; }"));
        assert!(STYLESHEET.contains(".management-detail > * { min-width: 0; }"));

        // Wide content scrolls or wraps inside its own box instead of widening the page.
        for guard in [
            ".table-wrap { overflow-x: auto; }",
            ".definition-list dd { overflow-wrap: anywhere; }",
        ] {
            assert!(
                STYLESHEET.contains(guard),
                "missing overflow guard: {guard}"
            );
        }
        assert!(STYLESHEET.contains(".json-inspector { max-height: 32rem; overflow: auto;"));
        assert!(STYLESHEET.contains(".code-snippet pre { overflow: auto;"));

        // Narrow widths tighten the same tokens rather than introducing a second system.
        let small_screen = STYLESHEET
            .split("@media (max-width: 42rem)")
            .nth(1)
            .expect("the console defines a small-screen breakpoint");
        assert!(small_screen.contains(".content { padding: 1rem; }"));
        assert!(small_screen.contains(".management-detail { gap: 1rem; }"));

        // Multi-column blocks collapse instead of overflowing.
        assert!(small_screen.contains(".definition-list { grid-template-columns: 1fr; }"));
        assert!(small_screen.contains(".form-grid { grid-template-columns: 1fr; }"));
        assert!(
            STYLESHEET
                .split("@media (max-width: 68rem)")
                .nth(1)
                .expect("the console defines a mid-width breakpoint")
                .contains(".detail-grid { grid-template-columns: 1fr; }")
        );
    }

    /// An `all` binding covers resources that do not exist yet, so a role assigned over it widens
    /// silently as realms and clients are created. That is the intended behavior and the one thing
    /// an administrator cannot infer from the set's name, so the console has to say it.
    #[test]
    fn resource_set_views_state_that_kind_wide_sets_widen() {
        const SETS: &str = include_str!("features/resource_sets.rs");

        assert!(SETS.contains("This set widens on its own"));
        assert!(SETS.contains("covers resources created later"));
        // The resolved list is shown before an assignment is submitted, not after.
        assert!(SETS.contains("This assignment will cover"));
        assert!(SETS.contains("widens_with_new_resources"));

        // A custom role is bounded by the composer's own permissions, and the console says so
        // rather than letting the refusal come as a surprise.
        assert!(SETS.contains("may only carry permissions you already hold"));
    }

    /// Resource sets decide how far administration reaches; they must not be presented as, or
    /// mixed into, application access.
    #[test]
    fn resource_set_views_do_not_grant_application_access() {
        const SETS: &str = include_str!("features/resource_sets.rs");

        for forbidden in [
            "create_client_user_assignment",
            "create_client_group_assignment",
            "list_client_access",
        ] {
            assert!(
                !SETS.contains(forbidden),
                "the resource-set feature must not reach {forbidden}"
            );
        }
        assert!(SETS.contains("ConsolePermission::RoleManage"));
    }

    /// Groups grant application access and never administration. The console has to say so, and
    /// must not offer a role or permission control on a Group surface — a Group that looks like it
    /// grants administration is the specific confusion this capability is required to avoid.
    #[test]
    fn group_views_never_offer_administration_controls() {
        const GROUPS: &str = include_str!("features/groups.rs");

        // The distinction is stated, not implied by layout.
        assert!(GROUPS.contains("never confer administration"));
        assert!(GROUPS.contains("This grants no administration."));

        // No role or permission mutation is reachable from a Group surface.
        for forbidden in [
            "assign_workspace_user_role",
            "revoke_workspace_user_role",
            "put_workspace_user_grant",
            "ConsolePermission::RoleManage",
        ] {
            assert!(
                !GROUPS.contains(forbidden),
                "the Group feature must not reach {forbidden}"
            );
        }

        // Group administration is gated on its own permission rather than user:write, so a Group
        // administrator cannot edit Workspace Users by side effect.
        assert!(GROUPS.contains("ConsolePermission::GroupManage"));
        assert!(!GROUPS.contains("ConsolePermission::UserManage"));
    }

    /// Access held through a Group is revoked by editing the Group, not the User. If the console
    /// showed one row per User it would send "revoke" to the wrong place and report success while
    /// access persisted.
    #[test]
    fn client_access_view_names_the_path_and_where_to_revoke_it() {
        const GROUPS: &str = include_str!("features/groups.rs");

        assert!(GROUPS.contains("ClientAccessPath::Direct"));
        assert!(GROUPS.contains("ClientAccessPath::Group"));
        assert!(GROUPS.contains("Inherited"));
        // The conferring Group is named and linked, not just flagged.
        assert!(GROUPS.contains("Route::WorkspaceGroupDetail"));
        assert!(GROUPS.contains("Remove them from {group_name}"));
        assert!(
            GROUPS.contains(
                "Removing a direct assignment does not remove access a group still grants."
            )
        );
    }

    /// Group surfaces carry no secret, and must not start carrying one silently.
    #[test]
    fn group_views_render_no_secret_material() {
        const GROUPS: &str = include_str!("features/groups.rs");

        for forbidden in [
            "client_secret",
            "session_handle",
            "password",
            "SecretInput",
            "csrf",
        ] {
            assert!(
                !GROUPS.contains(forbidden),
                "the Group feature must not reference {forbidden}"
            );
        }
    }

    /// A dense operational table is only navigable with a screen reader when each
    /// header announces the column it governs, so no `th` may ship without `scope`.
    #[test]
    fn every_data_table_header_declares_its_scope() {
        const FEATURES: [(&str, &str); 7] = [
            ("groups", include_str!("features/groups.rs")),
            ("resource_sets", include_str!("features/resource_sets.rs")),
            ("realms", include_str!("features/realms/mod.rs")),
            ("clients", include_str!("features/clients/mod.rs")),
            ("resources", include_str!("features/resources/mod.rs")),
            ("security", include_str!("features/security/mod.rs")),
            ("audit", include_str!("features/audit/mod.rs")),
        ];

        // `matches("th {")` also fires inside identifiers ending in "th", such as
        // `match &entry.path {`, so only count occurrences at a word boundary.
        fn element_starts(source: &str, element: &str) -> usize {
            let needle = format!("{element} {{");
            source
                .match_indices(&needle)
                .filter(|(index, _)| {
                    *index == 0
                        || !source[..*index]
                            .chars()
                            .next_back()
                            .is_some_and(|c| c.is_alphanumeric() || c == '_')
                })
                .count()
        }

        for (feature, source) in FEATURES {
            let headers = element_starts(source, "th");
            let scoped = source.matches("th { scope:").count();
            assert_eq!(
                headers,
                scoped,
                "{feature} renders {} table header(s) without `scope`",
                headers - scoped
            );
            if headers > 0 {
                assert!(
                    source.contains("caption { class: \"sr-only\""),
                    "{feature} renders a data table without a caption"
                );
            }
        }
    }

    /// The alert-dialog primitive injects its focus-trap script when its root
    /// mounts and arms the trap from an effect keyed on `open`. A dialog that is
    /// mounted already-open therefore never gets a trap, never receives focus,
    /// and never restores it — so every call site must keep the dialog mounted
    /// and drive it through the optional `action` payload.
    #[test]
    fn destructive_dialogs_are_driven_by_state_not_conditionally_mounted() {
        const CALL_SITES: [(&str, &str); 4] = [
            ("app shell", include_str!("main.rs")),
            ("clients", include_str!("features/clients/mod.rs")),
            ("security", include_str!("features/security/mod.rs")),
            (
                "compositions",
                include_str!("components/compositions/mod.rs"),
            ),
        ];

        // Assembled at runtime so these assertions do not match their own source.
        let hardcoded_open = format!("{}{}", "open", ": true");
        let call_site = format!("{}{}", "DestructiveActionDialog", " {");

        for (name, source) in CALL_SITES {
            assert!(
                !source.contains(&hardcoded_open),
                "{name} mounts a dialog already-open, which silently disables its focus trap"
            );
            for call in source.split(call_site.as_str()).skip(1) {
                let props = &call[..call.len().min(120)];
                assert!(
                    props.contains("action:"),
                    "{name} renders a destructive dialog without the optional `action` payload"
                );
            }
        }
    }

    /// Confirming a destructive dialog also closes it, and the close handler
    /// clears the pending signal. A confirm handler that reads that signal back
    /// therefore sees `None` and silently performs no mutation, so the target
    /// must be captured while the dialog is still open.
    #[test]
    fn destructive_confirm_handlers_do_not_read_back_the_pending_signal() {
        const CALL_SITES: [(&str, &str); 3] = [
            ("app shell", include_str!("main.rs")),
            ("clients", include_str!("features/clients/mod.rs")),
            ("security", include_str!("features/security/mod.rs")),
        ];
        let handler = format!("{}{}", "on_confirm", ":");

        for (name, source) in CALL_SITES {
            for body in source.split(handler.as_str()).skip(1) {
                let window = &body[..body.len().min(500)];
                for (offset, _) in window.match_indices("pending_") {
                    let rest = &window[offset..];
                    let end = rest
                        .find(|c: char| !c.is_alphanumeric() && c != '_')
                        .unwrap_or(rest.len());
                    assert!(
                        !rest[end..].starts_with("()"),
                        "{name} reads `{}` inside a confirm handler, which races the dialog close",
                        &rest[..end]
                    );
                }
            }
        }
    }

    #[test]
    fn screen_reader_only_content_is_hidden_visually_but_not_from_assistive_technology() {
        let rule = STYLESHEET
            .lines()
            .find(|line| line.starts_with(".sr-only {"))
            .expect("markup uses `sr-only`, so the stylesheet must define it");
        assert!(rule.contains("position: absolute"));
        assert!(rule.contains("clip-path: inset(50%)"));
        // `display: none` and `visibility: hidden` remove the node from the
        // accessibility tree, which would defeat the purpose.
        assert!(!rule.contains("display: none"));
        assert!(!rule.contains("visibility: hidden"));
    }

    #[test]
    fn branding_uses_the_supplied_lock_and_publishes_all_application_icons() {
        const SURFACES: [&str; 3] = [
            include_str!("main.rs"),
            include_str!("routes.rs"),
            include_str!("auth/server.rs"),
        ];
        let placeholder = ["class: \"brand-mark\"", "\"A\""].join(", ");
        for source in SURFACES {
            assert!(!source.contains(&placeholder));
        }
        assert!(include_str!("components/compositions/mod.rs").contains("/assets/lock.png"));
        assert!(!include_bytes!("../assets/lock.png").is_empty());
        assert!(!include_bytes!("../assets/favicon.ico").is_empty());
        assert!(!include_bytes!("../assets/web/favicon-16x16.png").is_empty());
        assert!(!include_bytes!("../assets/web/favicon-32x32.png").is_empty());
        assert!(!include_bytes!("../assets/web/apple-touch-icon.png").is_empty());
        assert!(!include_bytes!("../assets/web/android-chrome-192x192.png").is_empty());
        assert!(!include_bytes!("../assets/web/android-chrome-512x512.png").is_empty());
        let manifest = include_str!("../assets/web/site.webmanifest");
        assert!(manifest.contains("\"name\":\"Auth360\""));
        assert!(manifest.contains("android-chrome-192x192.png"));
        assert!(manifest.contains("android-chrome-512x512.png"));
    }

    #[test]
    fn feature_json_and_code_blocks_use_the_shared_copyable_components() {
        const FEATURES: [&str; 5] = [
            include_str!("features/realms/mod.rs"),
            include_str!("features/clients/mod.rs"),
            include_str!("features/security/mod.rs"),
            include_str!("features/audit/mod.rs"),
            include_str!("features/developer/mod.rs"),
        ];
        let direct_inspector = ["pre { class: ", "\"json-inspector\""].concat();
        for source in FEATURES {
            assert!(!source.contains(&direct_inspector));
        }
        let compositions = include_str!("components/compositions/mod.rs");
        assert!(compositions.contains("ClipboardCopy"));
        assert!(compositions.contains("navigator.clipboard.writeText(value)"));
        assert!(compositions.contains("aria_live: \"polite\""));
    }
}
