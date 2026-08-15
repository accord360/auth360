//! Capability-accurate metadata, JWKS, and integration guidance.

use dioxus::prelude::*;

use crate::{
    api::server_functions::{get_jwks, get_metadata, get_realm},
    components::compositions::{CodeSnippet, ErrorState, JsonInspector, LoadingTable},
    routes::RealmId,
};

#[component]
pub fn DeveloperPage(realm_id: RealmId) -> Element {
    let id = realm_id.0.clone();
    let realm = use_server_future(move || get_realm(id.clone()))?;
    match realm() {
        None => rsx! { LoadingTable { rows: 4 } },
        Some(Err(error)) => {
            rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }
        }
        Some(Ok(realm)) => rsx! { DeveloperDetails { slug: realm.slug } },
    }
}

#[component]
fn DeveloperDetails(slug: String) -> Element {
    let metadata_slug = slug.clone();
    let metadata = use_server_future(move || get_metadata(metadata_slug.clone()))?;
    let jwks = use_server_future(move || get_jwks(slug.clone()))?;
    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "Developer" } p { class: "page-description", "Trusted OAuth authorization-server metadata and public JWKS. Token, authorization, revocation, and introspection endpoints are not shown because they are not implemented." } } }
        div { class: "detail-grid",
            section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "OAuth metadata" } } div { class: "panel-body",
                match metadata() { None => rsx! { LoadingTable { rows: 2 } }, Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }, Some(Ok(value)) => { let raw = serde_json::to_string_pretty(&value).unwrap_or_default(); rsx! { JsonInspector { value: raw, label: "OAuth metadata JSON".to_string() } } } }
            } }
            section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "JWKS" } } div { class: "panel-body",
                match jwks() { None => rsx! { LoadingTable { rows: 2 } }, Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }, Some(Ok(value)) => { let raw = serde_json::to_string_pretty(&value).unwrap_or_default(); rsx! { JsonInspector { value: raw, label: "Public JWKS JSON".to_string() } } } }
            } }
        }
        section { class: "panel", style: "margin-top: 1rem",
            div { class: "panel-header", h2 { class: "panel-title", "Rust integration baseline" } }
            div { class: "panel-body",
                CodeSnippet { language: "toml".to_string(), code: "[dependencies]\nreqwest = { version = \"0.12\", features = [\"json\"] }\nserde = { version = \"1\", features = [\"derive\"] }".to_string() }
                p { class: "field-help", "Read the exact issuer and jwks_uri from metadata. Authorization and token flows are not shown because the current kernel does not advertise those endpoints." }
                div { class: "alert", "data-tone": "warning", "Authorization endpoint, token endpoint, revocation, introspection, UserInfo, and OIDC login are unavailable in this deployment." }
            }
        }
    }
}
