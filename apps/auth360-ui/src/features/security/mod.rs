//! Signing-key lifecycle and supported realm security policy presentation.

use dioxus::prelude::*;
use shared::{CollectionQuery, CreateSigningKeyRequest, SigningAlgorithm, SigningKeyStatus};

use crate::{
    api::server_functions::{
        activate_signing_key, create_signing_key, list_signing_keys, retire_signing_key,
    },
    components::{
        button::Button,
        compositions::{
            DestructiveActionDialog, EmptyState, ErrorState, LoadingTable, StatusBadge,
        },
    },
    routes::RealmId,
};

#[component]
pub fn SigningKeysPage(realm_id: RealmId) -> Element {
    let id = realm_id.0.clone();
    let mut keys = use_server_future(move || {
        list_signing_keys(
            id.clone(),
            CollectionQuery {
                limit: Some(50),
                ..Default::default()
            },
        )
    })?;
    let mut pending_activation = use_signal(|| None::<String>);
    let mut pending_retirement = use_signal(|| None::<String>);
    let mut mutation_error = use_signal(|| None::<String>);
    let realm = realm_id.0.clone();
    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "Signing Keys" } p { class: "page-description", "Only public key metadata is returned. Private signing material never enters the management response." } }
            div { class: "page-actions", Button { onclick: { let realm = realm.clone(); move |_| { let realm = realm.clone(); spawn(async move { match create_signing_key(realm, CreateSigningKeyRequest { algorithm: SigningAlgorithm::Es256 }).await { Ok(_) => keys.restart(), Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } }, "Generate staged ES256 key" } }
        }
        div { class: "alert", "Activation changes signing immediately; previous keys remain published through their verification overlap window." }
        if let Some(key_id) = pending_activation() {
            DestructiveActionDialog {
                open: true,
                on_open_change: move |open: bool| if !open { pending_activation.set(None) },
                title: "Activate signing key?".to_string(),
                realm: realm.clone(),
                environment: "development".to_string(),
                target_id: key_id.clone(),
                consequence: "New tokens will use this key immediately. The current active key becomes retiring and remains in JWKS until its verification window ends.".to_string(),
                confirm_label: "Activate key".to_string(),
                on_confirm: { let realm = realm.clone(); let key_id = key_id.clone(); move |_| { let realm = realm.clone(); let key_id = key_id.clone(); spawn(async move { match activate_signing_key(realm, key_id).await { Ok(_) => { pending_activation.set(None); keys.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } },
            }
        }
        if let Some(key_id) = pending_retirement() {
            DestructiveActionDialog {
                open: true,
                on_open_change: move |open: bool| if !open { pending_retirement.set(None) },
                title: "Retire verification key?".to_string(),
                realm: realm.clone(),
                environment: "development".to_string(),
                target_id: key_id.clone(),
                consequence: "The server will retire this key only after its verification overlap has elapsed. Once retired, it is no longer published for active verification.".to_string(),
                confirm_label: "Retire key".to_string(),
                on_confirm: { let realm = realm.clone(); let key_id = key_id.clone(); move |_| { let realm = realm.clone(); let key_id = key_id.clone(); spawn(async move { match retire_signing_key(realm, key_id).await { Ok(_) => { pending_retirement.set(None); keys.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } },
            }
        }
        if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
        section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Realm key set" } }
            match keys() {
                None => rsx! { LoadingTable { rows: 4 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(page)) if page.items.is_empty() => rsx! { EmptyState { title: "No signing keys".to_string(), description: "Generate a staged ES256 key, then activate it deliberately.".to_string() } },
                Some(Ok(page)) => rsx! { div { class: "table-wrap", table { class: "data-table",
                    thead { tr { th { "Key ID" } th { "kid" } th { "Algorithm" } th { "State" } th { "Not before" } th { "Verify until" } th { "Public JWK" } } }
                    tbody { for key in page.items { tr { key: "{key.id}",
                        td { class: "mono", "{key.id}" } td { class: "mono", "{key.kid}" } td { "ES256" }
                        td { StatusBadge { label: format!("{:?}", key.status), tone: match key.status { SigningKeyStatus::Active => "success".to_string(), SigningKeyStatus::Retiring => "warning".to_string(), _ => String::new() } }
                            if key.status == SigningKeyStatus::Staged { Button { onclick: { let id = key.id.clone(); move |_| pending_activation.set(Some(id.clone())) }, "Activate" } }
                            if key.status == SigningKeyStatus::Retiring { Button { onclick: { let key_id = key.id.clone(); move |_| pending_retirement.set(Some(key_id.clone())) }, "Retire after overlap" } }
                        }
                        td { "{key.not_before}" }
                        td { if let Some(verify_until) = key.verify_until { "{verify_until}" } else { "—" } }
                        td { details { summary { "Inspect" } pre { class: "json-inspector", {serde_json::to_string_pretty(&key.public_jwk).unwrap_or_default()} } } }
                    } } }
                } } },
            }
        }
    }
}
