//! OAuth Client, redirect URI, allowed-scope, and credential presentation.

use dioxus::prelude::*;
use shared::{
    AddRedirectUriRequest, ClientAuthMethod, CollectionQuery, CreateClientSecretRequest,
    CreateOAuthClientRequest, LifecycleStatus, OAuthClientType, UpdateOAuthClientRequest,
};

use crate::{
    api::server_functions::{
        add_redirect_uri, allow_client_scope, create_client, create_client_secret, get_client,
        list_allowed_scopes, list_client_credentials, list_clients, list_redirect_uris,
        remove_client_scope, remove_redirect_uri, revoke_client_credential, update_client,
    },
    components::{
        button::Button,
        compositions::{
            CopyField, DestructiveActionDialog, EmptyState, ErrorState, LoadingTable, StatusBadge,
        },
    },
    routes::{ClientId, RealmId, Route},
};

#[component]
pub fn ClientsPage(realm_id: RealmId) -> Element {
    let id = realm_id.0.clone();
    let mut search = use_signal(String::new);
    let mut status = use_signal(String::new);
    let mut cursor = use_signal(|| None::<String>);
    let mut cursor_history = use_signal(Vec::<Option<String>>::new);
    let mut clients = use_server_future(move || {
        let search = search();
        let status = status();
        list_clients(
            id.clone(),
            CollectionQuery {
                limit: Some(50),
                cursor: cursor(),
                search: if search.is_empty() {
                    None
                } else {
                    Some(search)
                },
                status: if status.is_empty() {
                    None
                } else {
                    Some(status)
                },
            },
        )
    })?;
    let mut creating = use_signal(|| false);
    let mut name = use_signal(String::new);
    let mut confidential = use_signal(|| false);
    let mut mutation_error = use_signal(|| None::<String>);
    let realm_for_create = realm_id.0.clone();
    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "OAuth Clients" } p { class: "page-description", "Software registrations remain distinct from Users, Agents, Services, and Workloads." } }
            div { class: "page-actions", Button { onclick: move |_| creating.set(!creating()), if creating() { "Cancel" } else { "Create client" } } }
        }
        if creating() {
            section { class: "panel", style: "margin-bottom: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Register OAuth client" } }
                form { class: "panel-body", onsubmit: move |event| { event.prevent_default(); let realm_id = realm_for_create.clone(); let input = CreateOAuthClientRequest {
                    name: name().trim().into(),
                    client_type: if confidential() { OAuthClientType::Confidential } else { OAuthClientType::Public },
                    token_endpoint_auth_method: if confidential() { ClientAuthMethod::ClientSecretBasic } else { ClientAuthMethod::None },
                    grant_types: if confidential() { vec!["client_credentials".into()] } else { vec!["authorization_code".into()] },
                    require_dpop: false,
                }; spawn(async move { match create_client(realm_id, input).await { Ok(_) => { creating.set(false); clients.restart(); }, Err(error) => mutation_error.set(Some(error.to_string())) } }); },
                    div { class: "form-grid",
                        label { class: "field", span { "Name" } input { class: "text-input", required: true, value: name, oninput: move |event| name.set(event.value()) } }
                        label { class: "field", span { "Client profile" } select { class: "select-input", onchange: move |event| confidential.set(event.value() == "confidential"), option { value: "public", "Public — Authorization Code + PKCE" } option { value: "confidential", "Confidential — Client Credentials" } } }
                    }
                    p { class: "field-help", "Public clients cannot receive secrets. Authorization Code clients always require PKCE S256. Legacy implicit and password grants are not offered." }
                    if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                    div { class: "form-actions", Button { r#type: "submit", "Create client" } }
                }
            }
        }
        form { class: "toolbar", onsubmit: move |event| { event.prevent_default(); cursor.set(None); cursor_history.set(Vec::new()); clients.restart(); },
            div { class: "filters", input { class: "text-input", placeholder: "Search name or client ID", value: search, oninput: move |event| search.set(event.value()) } select { class: "select-input", value: status, onchange: move |event| status.set(event.value()), option { value: "", "All statuses" } option { value: "active", "Active" } option { value: "disabled", "Disabled" } } }
            Button { r#type: "submit", "Apply filters" }
        }
        section { class: "panel",
            div { class: "panel-header", h2 { class: "panel-title", "Registered clients" } }
            match clients() {
                None => rsx! { LoadingTable { rows: 5 } },
                Some(Err(error)) => rsx! { ErrorState { message: error.to_string(), request_id: None } },
                Some(Ok(page)) if page.items.is_empty() => rsx! { EmptyState { title: "No OAuth clients".to_string(), description: "No client software is registered in this realm.".to_string() } },
                Some(Ok(page)) => { let next_cursor = page.next_cursor.clone(); rsx! { div { class: "table-wrap", table { class: "data-table",
                    thead { tr { th { "Client" } th { "Type" } th { "Authentication" } th { "Grant types" } th { "PKCE" } th { "DPoP" } th { "Status" } } }
                    tbody { for client in page.items { tr { key: "{client.id}",
                        td { Link { class: "entity-link", to: Route::ClientDetail { realm_id: realm_id.clone(), client_id: ClientId(client.id.clone()) }, "{client.name}" } div { class: "mono", "{client.id}" } }
                        td { "{client.client_type:?}" }
                        td { class: "mono", "{client.token_endpoint_auth_method:?}" }
                        td { class: "mono", {client.grant_types.join(", ")} }
                        td { if client.require_pkce { "Required" } else { "No" } }
                        td { if client.require_dpop { "Required" } else { "Optional" } }
                        td { StatusBadge { label: format!("{:?}", client.status), tone: if client.status == LifecycleStatus::Active { "success".to_string() } else { "danger".to_string() } } }
                    } } }
                } }
                    div { class: "pagination", span { "50 clients per page" } div { class: "pagination-actions", Button { disabled: cursor_history().is_empty(), onclick: move |_| { if let Some(previous) = cursor_history.write().pop() { cursor.set(previous); clients.restart(); } }, "Previous" } if let Some(next) = next_cursor { Button { onclick: move |_| { cursor_history.write().push(cursor()); cursor.set(Some(next.clone())); clients.restart(); }, "Next" } } } }
                } },
            }
        }
    }
}

#[component]
pub fn ClientDetailPage(realm_id: RealmId, client_id: ClientId) -> Element {
    let realm = realm_id.0.clone();
    let client = client_id.0.clone();
    let mut client_data = use_server_future({
        let realm = realm.clone();
        let client = client.clone();
        move || get_client(realm.clone(), client.clone())
    })?;
    let mut redirects = use_server_future({
        let realm = realm.clone();
        let client = client.clone();
        move || list_redirect_uris(realm.clone(), client.clone())
    })?;
    let mut credentials = use_server_future({
        let realm = realm.clone();
        let client = client.clone();
        move || list_client_credentials(realm.clone(), client.clone())
    })?;
    let mut allowed_scopes = use_server_future({
        let realm = realm.clone();
        let client = client.clone();
        move || {
            list_allowed_scopes(
                realm.clone(),
                client.clone(),
                CollectionQuery {
                    limit: Some(100),
                    ..Default::default()
                },
            )
        }
    })?;
    let mut redirect = use_signal(String::new);
    let mut scope_id = use_signal(String::new);
    let mut editing = use_signal(|| false);
    let mut edit_name = use_signal(String::new);
    let mut edit_dpop = use_signal(|| false);
    let mut secret = use_signal(|| None::<String>);
    let mut mutation_error = use_signal(|| None::<String>);
    let mut pending_removal = use_signal(|| None::<(String, String)>);
    match client_data() {
        None => rsx! { LoadingTable { rows: 6 } },
        Some(Err(error)) => rsx! { ErrorState { message: error.to_string(), request_id: None } },
        Some(Ok(client_record)) => {
            let is_confidential = client_record.client_type == OAuthClientType::Confidential;
            rsx! {
                header { class: "page-header", div { h1 { class: "page-title", "{client_record.name}" } p { class: "page-description mono", "{client_record.id}" } } div { class: "page-actions", StatusBadge { label: format!("{:?}", client_record.status), tone: if client_record.status == LifecycleStatus::Active { "success".to_string() } else { "danger".to_string() } } Button { onclick: { let current_name = client_record.name.clone(); let current_dpop = client_record.require_dpop; move |_| { edit_name.set(current_name.clone()); edit_dpop.set(current_dpop); editing.set(!editing()); } }, if editing() { "Cancel" } else { "Edit client" } } } }
                if let Some((kind, target_id)) = pending_removal() {
                    DestructiveActionDialog {
                        open: true,
                        on_open_change: move |open: bool| if !open { pending_removal.set(None) },
                        title: if kind == "credential" { "Revoke client credential?".to_string() } else { format!("Remove {kind}?") },
                        realm: realm.clone(),
                        environment: "development".to_string(),
                        target_id: target_id.clone(),
                        consequence: if kind == "credential" { "Only this credential is revoked; overlapping credentials remain active. The plaintext secret cannot be recovered.".to_string() } else if kind == "redirect URI" { "Authorization requests using this exact redirect URI will stop matching.".to_string() } else { "The client can no longer request this scope.".to_string() },
                        confirm_label: if kind == "credential" { "Revoke credential".to_string() } else { "Remove".to_string() },
                        on_confirm: { let realm = realm.clone(); let client = client.clone(); let kind = kind.clone(); let target_id = target_id.clone(); move |_| { let realm = realm.clone(); let client = client.clone(); let kind = kind.clone(); let target_id = target_id.clone(); spawn(async move { let result = match kind.as_str() { "credential" => revoke_client_credential(realm, client, target_id).await, "redirect URI" => remove_redirect_uri(realm, client, target_id).await, _ => remove_client_scope(realm, client, target_id).await }; match result { Ok(()) => { pending_removal.set(None); redirects.restart(); credentials.restart(); allowed_scopes.restart(); }, Err(error) => mutation_error.set(Some(error.to_string())) } }); } },
                    }
                }
                if editing() { section { class: "panel", style: "margin-bottom: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Client settings" } }
                    form { class: "panel-body", onsubmit: { let realm = realm.clone(); let client = client.clone(); let status = client_record.status; move |event| { event.prevent_default(); let realm = realm.clone(); let client = client.clone(); let input = UpdateOAuthClientRequest { name: edit_name().trim().into(), status, require_dpop: edit_dpop() }; spawn(async move { match update_client(realm, client, input).await { Ok(_) => { editing.set(false); client_data.restart(); }, Err(error) => mutation_error.set(Some(error.to_string())) } }); } },
                        div { class: "form-grid", label { class: "field", span { "Name" } input { class: "text-input", required: true, value: edit_name, oninput: move |event| edit_name.set(event.value()) } } label { class: "field", span { "Sender constraint" } select { class: "select-input", value: if edit_dpop() { "required" } else { "optional" }, onchange: move |event| edit_dpop.set(event.value() == "required"), option { value: "optional", "DPoP optional" } option { value: "required", "DPoP required" } } } }
                        div { class: "form-actions", Button { r#type: "submit", "Save client" } }
                    }
                } }
                div { class: "detail-grid",
                    section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "OAuth settings" } } div { class: "panel-body", dl { class: "definition-list",
                        dt { "Client type" } dd { "{client_record.client_type:?}" }
                        dt { "Authentication" } dd { class: "mono", "{client_record.token_endpoint_auth_method:?}" }
                        dt { "Grant types" } dd { class: "mono", {client_record.grant_types.join(", ")} }
                        dt { "PKCE" } dd { if client_record.require_pkce { "Required (S256)" } else { "Not required" } }
                        dt { "DPoP" } dd { if client_record.require_dpop { "Required" } else { "Optional" } }
                    } } }
                    section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Client ID" } } div { class: "panel-body", CopyField { label: "Client ID".to_string(), value: client_record.id.clone() } } }
                }
                section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Exact redirect URIs" } }
                    div { class: "panel-body",
                        form { class: "toolbar", onsubmit: { let realm = realm.clone(); let client = client.clone(); move |event| { event.prevent_default(); let realm = realm.clone(); let client = client.clone(); let value = redirect().trim().to_string(); spawn(async move { match add_redirect_uri(realm, client, AddRedirectUriRequest { redirect_uri: value }).await { Ok(_) => { redirect.set(String::new()); redirects.restart(); }, Err(error) => mutation_error.set(Some(error.to_string())) } }); } },
                            input { class: "text-input", style: "flex: 1", r#type: "url", required: true, placeholder: "https://app.example/callback", value: redirect, oninput: move |event| redirect.set(event.value()) }
                            Button { r#type: "submit", "Add exact URI" }
                        }
                        match redirects() { None => rsx! { LoadingTable { rows: 2 } }, Some(Err(error)) => rsx! { ErrorState { message: error.to_string(), request_id: None } }, Some(Ok(values)) if values.is_empty() => rsx! { p { class: "field-help", "No redirect URIs registered." } }, Some(Ok(values)) => rsx! { ul { for value in values { li { class: "copy-field", span { class: "mono copy-value", "{value.redirect_uri}" } Button { onclick: { let id = value.id.clone(); move |_| pending_removal.set(Some(("redirect URI".into(), id.clone()))) }, "Remove" } } } } } }
                    }
                }
                section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Credentials" }
                    if is_confidential { Button { onclick: { let realm = realm.clone(); let client = client.clone(); move |_| { let realm = realm.clone(); let client = client.clone(); spawn(async move { match create_client_secret(realm, client, CreateClientSecretRequest { expires_at: None }).await { Ok(created) => { secret.set(Some(created.secret)); credentials.restart(); }, Err(error) => mutation_error.set(Some(error.to_string())) } }); } }, "Create secret" } }
                }
                    div { class: "panel-body",
                        if let Some(value) = secret() { div { class: "alert", "data-tone": "warning", strong { "Copy this secret now. It cannot be retrieved again." } CopyField { label: "One-time client secret".to_string(), value } Button { onclick: move |_| secret.set(None), "I have stored it safely" } } }
                        if !is_confidential { p { class: "field-help", "Public clients never receive client secrets." } }
                        match credentials() { None => rsx! { LoadingTable { rows: 2 } }, Some(Err(error)) => rsx! { ErrorState { message: error.to_string(), request_id: None } }, Some(Ok(values)) if values.is_empty() => rsx! { p { class: "field-help", "No credential metadata." } }, Some(Ok(values)) => rsx! { div { class: "table-wrap", table { class: "data-table", thead { tr { th { "Credential ID" } th { "Status" } th { "Created" } th { "Expires" } th { "Action" } } } tbody { for value in values { tr { key: "{value.id}", td { class: "mono", "{value.id}" } td { "{value.status:?}" } td { "{value.created_at}" } td { if let Some(expires) = value.expires_at { "{expires}" } else { "—" } } td { if value.status == LifecycleStatus::Active { Button { onclick: { let id = value.id.clone(); move |_| pending_removal.set(Some(("credential".into(), id.clone()))) }, "Revoke" } } else { "—" } } } } } } } } }
                        if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                    }
                }
                section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Allowed scopes" } }
                    div { class: "panel-body",
                        form { class: "toolbar", onsubmit: { let realm = realm.clone(); let client = client.clone(); move |event| { event.prevent_default(); let realm = realm.clone(); let client = client.clone(); let scope = scope_id().trim().to_string(); spawn(async move { match allow_client_scope(realm, client, scope).await { Ok(_) => { scope_id.set(String::new()); allowed_scopes.restart(); }, Err(error) => mutation_error.set(Some(error.to_string())) } }); } },
                            input { class: "text-input mono", style: "flex: 1", required: true, placeholder: "scp_…", value: scope_id, oninput: move |event| scope_id.set(event.value()) }
                            Button { r#type: "submit", "Allow scope" }
                        }
                        p { class: "field-help", "Assignments are same-realm enforced. Use the Resource Server detail to inspect stable scope IDs." }
                        match allowed_scopes() { None => rsx! { LoadingTable { rows: 2 } }, Some(Err(error)) => rsx! { ErrorState { message: error.to_string(), request_id: None } }, Some(Ok(page)) if page.items.is_empty() => rsx! { p { class: "field-help", "No scopes are allowed for this client." } }, Some(Ok(page)) => rsx! { ul { for value in page.items { li { class: "copy-field", span { class: "mono copy-value", "{value.scope_id}" } Button { onclick: { let id = value.scope_id.clone(); move |_| pending_removal.set(Some(("scope assignment".into(), id.clone()))) }, "Remove" } } } } } }
                    }
                }
            }
        }
    }
}
