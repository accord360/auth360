mod api;
mod auth;
mod components;
mod copy;
mod features;
mod form_values;
mod migration_guards;
mod routes;
mod state;
mod theme;

use dioxus::prelude::*;
use routes::Route;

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

    const PRODUCTION_CSP: &str = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'";
    const DEVELOPMENT_CSP: &str = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'";

    fn content_security_policy() -> &'static str {
        if cfg!(debug_assertions) {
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

        #[test]
        fn csp_allows_dioxus_runtime_and_wasm_evaluation() {
            for policy in [PRODUCTION_CSP, DEVELOPMENT_CSP] {
                assert!(policy.contains("'wasm-unsafe-eval'"));
                assert!(policy.contains("script-src 'self' 'unsafe-inline' 'unsafe-eval'"));
            }
        }
    }
}

#[component]
fn App() -> Element {
    rsx! {
        document::Title { "Auth360 Admin Console" }
        document::Meta { name: "description", content: "Tenant and Realm administration for Auth360" }
        document::Link { rel: "icon", r#type: "image/x-icon", href: asset!("/assets/favicon.ico") }
        document::Stylesheet { href: asset!("/assets/dx-components-theme.css") }
        document::Stylesheet { href: asset!("/assets/main.css") }
        // Must load after both of the above: it re-points the vendored component ramp onto
        // main.css's semantic tokens at equal `:root` specificity, so it wins on document order.
        document::Stylesheet { href: asset!("/assets/component-bridge.css") }
        document::Stylesheet { href: asset!("/assets/tailwind.css") }
        components::compositions::ThemeBootstrapScript {}
        Router::<Route> {}
    }
}

#[component]
fn AppShell() -> Element {
    rsx! { features::identity_console::IdentityShell {} }
}
