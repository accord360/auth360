//! Signing-key lifecycle and supported realm security policy presentation.

use dioxus::prelude::*;
use shared::{
    CollectionQuery, ConsolePermission, CreateSigningKeyRequest, SigningAlgorithm, SigningKeyStatus,
};

use crate::{
    api::server_functions::{
        activate_signing_key, create_signing_key, list_signing_keys, retire_signing_key,
    },
    components::{
        button::Button,
        compositions::{
            DestructiveAction, DestructiveActionDialog, EmptyState, ErrorState, InlineCopy,
            JsonInspector, LoadingTable, StatusBadge,
        },
    },
    routes::RealmId,
};

#[component]
pub fn SigningKeysPage(realm_id: RealmId) -> Element {
    let can_rotate = try_consume_context::<crate::state::WorkspaceStateContext>()
        .is_some_and(|operator| operator.permits(ConsolePermission::KeysRotate, Some(&realm_id.0)));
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
    // Confirming a dialog also closes it, and the close handler clears the pending
    // signal. The target is therefore captured here, while the dialog is open,
    // rather than read back inside the confirm handler.
    let activating = pending_activation();
    let retiring = pending_retirement();
    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "Signing Keys" } p { class: "page-description", "Only public key metadata is returned. Private signing material never enters the management response." } }
            if can_rotate { div { class: "page-actions", Button { onclick: { let realm = realm.clone(); move |_| { let realm = realm.clone(); spawn(async move { match create_signing_key(realm, CreateSigningKeyRequest { algorithm: SigningAlgorithm::Es256 }).await { Ok(_) => keys.restart(), Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } }, "Generate staged ES256 key" } } }
        }
        div { class: "alert", "Activation changes signing immediately; previous keys remain published through their verification overlap window." }
        DestructiveActionDialog {
            action: activating.clone().map(|key_id| DestructiveAction {
                title: "Activate signing key?".to_string(),
                realm: realm.clone(),
                environment: "development".to_string(),
                target_id: key_id,
                consequence: "New tokens will use this key immediately. The current active key becomes retiring and remains in JWKS until its verification window ends.".to_string(),
                confirm_label: "Activate key".to_string(),
            }),
            on_open_change: move |open: bool| if !open { pending_activation.set(None) },
            on_confirm: { let realm = realm.clone(); let target = activating.clone(); move |_| { let Some(key_id) = target.clone() else { return }; let realm = realm.clone(); spawn(async move { match activate_signing_key(realm, key_id).await { Ok(_) => { pending_activation.set(None); keys.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } },
        }
        DestructiveActionDialog {
            action: retiring.clone().map(|key_id| DestructiveAction {
                title: "Retire verification key?".to_string(),
                realm: realm.clone(),
                environment: "development".to_string(),
                target_id: key_id,
                consequence: "The server will retire this key only after its verification overlap has elapsed. Once retired, it is no longer published for active verification.".to_string(),
                confirm_label: "Retire key".to_string(),
            }),
            on_open_change: move |open: bool| if !open { pending_retirement.set(None) },
            on_confirm: { let realm = realm.clone(); let target = retiring.clone(); move |_| { let Some(key_id) = target.clone() else { return }; let realm = realm.clone(); spawn(async move { match retire_signing_key(realm, key_id).await { Ok(_) => { pending_retirement.set(None); keys.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } },
        }
        if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
        section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Realm key set" } }
            match keys() {
                None => rsx! { LoadingTable { rows: 4 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(page)) if page.items.is_empty() => rsx! { EmptyState { title: "No signing keys".to_string(), description: "Generate a staged ES256 key, then activate it deliberately.".to_string() } },
                Some(Ok(page)) => rsx! { div { class: "table-wrap", table { class: "data-table",
                    caption { class: "sr-only", "Realm signing keys and their lifecycle state" }
                    thead { tr { th { scope: "col", "Key ID" } th { scope: "col", "kid" } th { scope: "col", "Algorithm" } th { scope: "col", "State" } th { scope: "col", "Not before" } th { scope: "col", "Verify until" } th { scope: "col", "Public JWK" } } }
                    tbody { for key in page.items { tr { key: "{key.id}",
                        td { InlineCopy { label: "Signing key ID".to_string(), value: key.id.clone(), mono: true } } td { InlineCopy { label: "Signing key kid".to_string(), value: key.kid.clone(), mono: true } } td { "ES256" }
                        td { StatusBadge { label: format!("{:?}", key.status), tone: match key.status { SigningKeyStatus::Active => "success".to_string(), SigningKeyStatus::Retiring => "warning".to_string(), _ => String::new() } }
                            if can_rotate && key.status == SigningKeyStatus::Staged { Button { onclick: { let id = key.id.clone(); move |_| pending_activation.set(Some(id.clone())) }, "Activate" } }
                            if can_rotate && key.status == SigningKeyStatus::Retiring { Button { onclick: { let key_id = key.id.clone(); move |_| pending_retirement.set(Some(key_id.clone())) }, "Retire after overlap" } }
                        }
                        td { "{key.not_before}" }
                        td { if let Some(verify_until) = key.verify_until { "{verify_until}" } else { "—" } }
                        td { details { summary { "Inspect" } JsonInspector { value: serde_json::to_string_pretty(&key.public_jwk).unwrap_or_default(), label: "Public JWK JSON".to_string() } } }
                    } } }
                } } },
            }
        }
    }
}
