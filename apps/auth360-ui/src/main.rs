mod api;
mod auth;
mod components;
mod features;
mod routes;
mod state;

use api::server_functions::{get_capabilities, list_realms};
use components::{
    button::Button,
    compositions::{DestructiveActionDialog, StatusBadge},
};
use dioxus::prelude::*;
use routes::{AuditRouteQuery, CollectionRouteQuery, RealmId, Route};
use shared::{CollectionQuery, ConsoleCapability};
use state::{CapabilityContext, DirtyStateContext, NotificationContext, RealmContext};

fn main() {
    #[cfg(all(feature = "server", debug_assertions))]
    load_development_env();

    #[cfg(all(not(feature = "server"), any(feature = "desktop", feature = "mobile")))]
    dioxus::fullstack::set_server_url(option_env!("SERVER_URL").unwrap_or("http://localhost:8080"));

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
        router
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
        document::Stylesheet { href: asset!("/assets/dx-components-theme.css") }
        document::Stylesheet { href: asset!("/assets/main.css") }
        Router::<Route> {}
    }
}

#[component]
fn AppShell() -> Element {
    let mut mobile_open = use_signal(|| false);
    let capabilities = use_server_future(get_capabilities)?;
    let realms = use_server_future(|| {
        list_realms(CollectionQuery {
            limit: Some(100),
            ..Default::default()
        })
    })?;
    let current = use_route::<Route>();
    let navigator = use_navigator();
    let realm_id = route_realm(&current);
    let mut realm_context = use_signal(|| realm_id.clone().map(RealmId));
    let mut capability_context = use_signal(Vec::new);
    let notification_context = use_signal(Vec::new);
    let mut dirty_context = use_signal(|| false);
    let mut pending_realm = use_signal(|| None::<String>);
    use_context_provider(|| RealmContext(realm_context));
    use_context_provider(|| CapabilityContext(capability_context));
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
    let realm_page = realms().and_then(Result::ok);
    let realm_name = realm_page
        .clone()
        .and_then(|page| {
            page.items
                .into_iter()
                .find(|realm| Some(&realm.id) == realm_id.as_ref())
        })
        .map(|realm| realm.name)
        .unwrap_or_else(|| realm_id.clone().unwrap_or_else(|| "Platform".into()));
    let supports = |capability| {
        capabilities()
            .and_then(Result::ok)
            .is_some_and(|manifest| manifest.supports(capability))
    };

    rsx! {
        div { class: "app-shell",
            if let Some(target_realm) = pending_realm() {
                DestructiveActionDialog {
                    open: true,
                    on_open_change: move |open: bool| if !open { pending_realm.set(None) },
                    title: "Discard unsaved changes?".to_string(),
                    realm: realm_name.clone(),
                    environment: "development".to_string(),
                    target_id: target_realm.clone(),
                    consequence: "Switching trust boundaries discards the current form state. No mutation has been submitted.".to_string(),
                    confirm_label: "Discard and switch".to_string(),
                    on_confirm: move |_| {
                        dirty_context.set(false);
                        pending_realm.set(None);
                        if target_realm.starts_with("rlm_") {
                            navigator.push(Route::RealmOverview { realm_id: RealmId(target_realm.clone()) });
                        } else {
                            navigator.push(Route::Realms {});
                        }
                        mobile_open.set(false);
                    },
                }
            }
            if mobile_open() {
                button { class: "mobile-backdrop", aria_label: "Close navigation", onclick: move |_| mobile_open.set(false) }
            }
            aside { class: "sidebar", "data-open": mobile_open(),
                Link { class: "brand", to: Route::Home {}, onclick: move |_| mobile_open.set(false),
                    span { class: "brand-mark", "A" }
                    span { class: "brand-copy", strong { "Auth360" } span { "Security control plane" } }
                }
                div { class: "realm-context",
                    p { class: "realm-context-label", "Current trust boundary" }
                    div { class: "realm-context-value", "{realm_name}" }
                    if let Some(page) = realm_page.clone() {
                        label { class: "field", style: "margin-top: .55rem",
                            span { class: "field-help", "Switch realm" }
                            select {
                                class: "select-input",
                                value: realm_id.clone().unwrap_or_default(),
                                onchange: move |event| {
                                    let value = event.value();
                                    if dirty_context() {
                                        pending_realm.set(Some(value));
                                    } else {
                                        if value.starts_with("rlm_") {
                                            navigator.push(Route::RealmOverview { realm_id: RealmId(value) });
                                        } else {
                                            navigator.push(Route::Realms {});
                                        }
                                        mobile_open.set(false);
                                    }
                                },
                                option { value: "", "Platform" }
                                for realm in page.items {
                                    option { key: "{realm.id}", value: "{realm.id}", "{realm.name}" }
                                }
                            }
                        }
                    }
                    div { class: "environment-badge", span { class: "environment-dot" } "Development bootstrap" }
                }
                nav { class: "nav", aria_label: "Console navigation",
                    NavGroup { title: "Platform", links: vec![("Realms".into(), Route::Realms {})] }
                    if let Some(realm_id) = realm_id.clone() {
                        NavGroup { title: "Realm", links: vec![("Overview".into(), Route::RealmOverview { realm_id: RealmId(realm_id.clone()) })] }
                        NavGroup { title: "Applications", links: vec![("OAuth Clients".into(), Route::Clients { realm_id: RealmId(realm_id.clone()), query: CollectionRouteQuery::default() })] }
                        NavGroup { title: "Resources", links: vec![("Resource Servers".into(), Route::Resources { realm_id: RealmId(realm_id.clone()) })] }
                        NavGroup { title: "Security", links: vec![("Signing Keys".into(), Route::SigningKeys { realm_id: RealmId(realm_id.clone()) })] }
                        NavGroup { title: "Observability", links: vec![("Audit Log".into(), Route::Audit { realm_id: RealmId(realm_id.clone()), query: AuditRouteQuery::default() })] }
                        NavGroup { title: "Developer", links: vec![("Metadata & JWKS".into(), Route::Developer { realm_id: RealmId(realm_id) })] }
                        UnavailableNav { title: "Identities", items: vec!["Users", "Agents", "Services", "Workloads"] }
                        UnavailableNav { title: "Authorization", items: vec!["Roles", "Grants", "Policies", "Explorer"] }
                        UnavailableNav { title: "Agent Access", items: vec!["Delegations", "Approvals", "Executions"] }
                    }
                }
            }
            main { class: "app-main",
                header { class: "topbar",
                    div { class: "topbar-actions",
                        Button { class: "mobile-nav-toggle", aria_label: "Open navigation", onclick: move |_| mobile_open.set(true), "Menu" }
                        span { class: "breadcrumb", "Auth360 / {realm_name}" }
                    }
                    div { class: "operator",
                        StatusBadge { label: if supports(ConsoleCapability::RealmManagement) { "Kernel connected".to_string() } else { "Unavailable".to_string() }, tone: if supports(ConsoleCapability::RealmManagement) { "success".to_string() } else { "danger".to_string() } }
                        span { class: "operator-avatar", "B" }
                        span { class: "operator-copy", "Bootstrap operator" }
                    }
                }
                div { class: "content", Outlet::<Route> {} }
            }
        }
    }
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
