//! OAuth Client, redirect URI, allowed-scope, and credential presentation.

use dioxus::prelude::*;
use shared::{
    AddRedirectUriRequest, ClientAuthMethod, CollectionQuery, ConsolePermission,
    CreateClientSecretRequest, CreateOAuthClientRequest, LifecycleStatus, OAuthClientType,
    UpdateOAuthClientRequest,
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
            CollectionPager, CopyField, DestructiveAction, DestructiveActionDialog, EmptyState,
            ErrorState, InlineCopy, JsonInspector, LoadingTable, StatusBadge,
        },
        tabs::{TabContent, TabList, TabTrigger, Tabs},
    },
    routes::{ClientId, CollectionRouteQuery, RealmId, Route},
    state::OneTimeSecret,
};

#[component]
pub fn ClientsPage(realm_id: RealmId, query: CollectionRouteQuery) -> Element {
    let can_manage =
        try_consume_context::<crate::state::WorkspaceStateContext>().is_some_and(|operator| {
            operator.permits(ConsolePermission::ClientManage, Some(&realm_id.0))
        });
    let id = realm_id.0.clone();
    let initial_search = query.search.clone();
    let initial_status = query.status.clone();
    let query_for_request = query.clone();
    let mut search = use_signal(move || initial_search);
    let mut status = use_signal(move || initial_status);
    let mut clients = use_server_future(move || {
        list_clients(
            id.clone(),
            CollectionQuery {
                limit: Some(50),
                cursor: query_for_request.cursor.clone(),
                search: if query_for_request.search.is_empty() {
                    None
                } else {
                    Some(query_for_request.search.clone())
                },
                status: if query_for_request.status.is_empty() {
                    None
                } else {
                    Some(query_for_request.status.clone())
                },
            },
        )
    })?;
    let navigator = use_navigator();
    let mut creating = use_signal(|| false);
    let mut name = use_signal(String::new);
    let mut confidential = use_signal(|| false);
    let mut mutation_error = use_signal(|| None::<String>);
    let realm_for_create = realm_id.0.clone();
    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "OAuth Clients" } p { class: "page-description", "Software registrations remain distinct from Users, Agents, Services, and Workloads." } }
            if can_manage { div { class: "page-actions", Button { onclick: move |_| creating.set(!creating()), if creating() { "Cancel" } else { "Create client" } } } }
        }
        if can_manage && creating() {
            section { class: "panel", style: "margin-bottom: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Register OAuth client" } }
                form { class: "panel-body", onsubmit: move |event| { event.prevent_default(); let realm_id = realm_for_create.clone(); let input = CreateOAuthClientRequest {
                    name: name().trim().into(),
                    client_type: if confidential() { OAuthClientType::Confidential } else { OAuthClientType::Public },
                    token_endpoint_auth_method: if confidential() { ClientAuthMethod::ClientSecretBasic } else { ClientAuthMethod::None },
                    grant_types: if confidential() { vec!["client_credentials".into()] } else { vec!["authorization_code".into()] },
                    require_dpop: false,
                }; spawn(async move { match create_client(realm_id, input).await { Ok(_) => { creating.set(false); clients.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); },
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
        form { class: "toolbar", onsubmit: { let realm_id = realm_id.clone(); move |event| { event.prevent_default(); navigator.replace(Route::Clients { realm_id: realm_id.clone(), query: CollectionRouteQuery { search: search().trim().into(), status: status(), cursor: None } }); } },
            div { class: "filters", input { class: "text-input", aria_label: "Search clients by name or client ID", placeholder: "Search name or client ID", value: search, oninput: move |event| search.set(event.value()) } select { class: "select-input", aria_label: "Filter by lifecycle status", value: status, onchange: move |event| status.set(event.value()), option { value: "", "All statuses" } option { value: "active", "Active" } option { value: "disabled", "Disabled" } } }
            Button { r#type: "submit", "Apply filters" }
        }
        section { class: "panel",
            div { class: "panel-header", h2 { class: "panel-title", "Registered clients" } }
            match clients() {
                None => rsx! { LoadingTable { rows: 5 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(page)) if page.items.is_empty() => rsx! { EmptyState { title: "No OAuth clients".to_string(), description: "No client software is registered in this realm.".to_string() } },
                Some(Ok(page)) => { let next_cursor = page.next_cursor.clone(); rsx! { div { class: "table-wrap", table { class: "data-table",
                    caption { class: "sr-only", "Registered OAuth Clients in this realm" }
                    thead { tr { th { scope: "col", "Client" } th { scope: "col", "Type" } th { scope: "col", "Authentication" } th { scope: "col", "Grant types" } th { scope: "col", "PKCE" } th { scope: "col", "DPoP" } th { scope: "col", "Status" } } }
                    tbody { for client in page.items { tr { key: "{client.id}",
                        td { Link { class: "entity-link", to: Route::ClientDetail { realm_id: realm_id.clone(), client_id: ClientId(client.id.clone()) }, "{client.name}" } div { InlineCopy { label: "Client ID".to_string(), value: client.id.clone(), mono: true } } }
                        td { "{client.client_type:?}" }
                        td { class: "mono", "{client.token_endpoint_auth_method:?}" }
                        td { class: "mono", {client.grant_types.join(", ")} }
                        td { if client.require_pkce { "Required" } else { "No" } }
                        td { if client.require_dpop { "Required" } else { "Optional" } }
                        td { StatusBadge { label: format!("{:?}", client.status), tone: if client.status == LifecycleStatus::Active { "success".to_string() } else { "danger".to_string() } } }
                    } } }
                } }
                    CollectionPager { label: "OAuth Client pages".to_string(), has_previous: query.cursor.is_some(), next_cursor, on_previous: move |_| { navigator.go_back(); }, on_next: { let realm_id = realm_id.clone(); let search = query.search.clone(); let status = query.status.clone(); move |next: String| { navigator.push(Route::Clients { realm_id: realm_id.clone(), query: CollectionRouteQuery { search: search.clone(), status: status.clone(), cursor: Some(next) } }); } } }
                } },
            }
        }
    }
}

#[component]
pub fn ClientDetailPage(realm_id: RealmId, client_id: ClientId) -> Element {
    let operator = try_consume_context::<crate::state::WorkspaceStateContext>();
    let can_manage = operator.is_some_and(|operator| {
        operator.permits(ConsolePermission::ClientManage, Some(&realm_id.0))
    });
    let mut dirty = use_context::<crate::state::DirtyStateContext>();
    use_drop(move || dirty.set(false));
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
    let mut secret = use_signal(OneTimeSecret::default);
    let mut mutation_error = use_signal(|| None::<String>);
    let mut pending_removal = use_signal(|| None::<(String, String)>);
    // Confirming also closes the dialog, and the close handler clears this signal,
    // so the target is captured while the dialog is open rather than read back
    // inside the confirm handler.
    let removing = pending_removal();
    let mut submitting = use_signal(|| false);
    match client_data() {
        None => rsx! { LoadingTable { rows: 6 } },
        Some(Err(error)) => {
            rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }
        }
        Some(Ok(client_record)) => {
            let can_share = operator
                .is_some_and(|operator| operator.owns_workspace(&client_record.workspace_id));
            let is_confidential = client_record.client_type == OAuthClientType::Confidential;
            let safe_raw =
                serde_json::to_string_pretty(&client_record).unwrap_or_else(|_| "{}".into());
            let redirect_count = redirects().and_then(Result::ok).map(|values| values.len());
            let credential_count = credentials()
                .and_then(Result::ok)
                .map(|values| values.len());
            let scope_count = allowed_scopes()
                .and_then(Result::ok)
                .map(|page| page.items.len());
            rsx! {
                div { class: "management-detail",
                header { class: "page-header", div { h1 { class: "page-title", "{client_record.name}" } p { class: "page-description", InlineCopy { label: "Client ID".to_string(), value: client_record.id.clone(), mono: true } } } div { class: "page-actions", StatusBadge { label: format!("{:?}", client_record.status), tone: if client_record.status == LifecycleStatus::Active { "success".to_string() } else { "danger".to_string() } } if can_manage { Button { onclick: { let current_name = client_record.name.clone(); let current_dpop = client_record.require_dpop; move |_| { edit_name.set(current_name.clone()); edit_dpop.set(current_dpop); if editing() { dirty.set(false); } editing.set(!editing()); } }, if editing() { "Cancel" } else { "Edit client" } } } } }
                Tabs { default_value: "overview", horizontal: true,
                    TabList {
                        TabTrigger { value: "overview", index: 0usize, "Overview" }
                        TabTrigger { value: "oauth", index: 1usize, "OAuth settings" }
                        TabTrigger { value: "security", index: 2usize, "Access & security" }
                        TabTrigger { value: "activity", index: 3usize, "Activity" }
                        TabTrigger { value: "raw", index: 4usize, "Raw" }
                    }
                    TabContent { value: "overview", index: 0usize, dl { class: "definition-list", dt { "Client ID" } dd { InlineCopy { label: "Client ID".to_string(), value: client_record.id.clone(), mono: true } } dt { "Workspace" } dd { InlineCopy { label: "Workspace ID".to_string(), value: client_record.workspace_id.clone(), mono: true } } dt { "Created by Account" } dd { InlineCopy { label: "Creator Account ID".to_string(), value: client_record.created_by_account_id.clone().unwrap_or_else(|| "Migration provenance".into()), mono: true } } dt { "Created by Workspace User" } dd { InlineCopy { label: "Creator Workspace User ID".to_string(), value: client_record.created_by_workspace_user_id.clone().unwrap_or_else(|| "Migration provenance".into()), mono: true } } dt { "Lifecycle" } dd { "{client_record.status:?}" } dt { "Created" } dd { "{client_record.created_at}" } dt { "Updated" } dd { "{client_record.updated_at}" } } }
                    TabContent { value: "oauth", index: 1usize, dl { class: "definition-list", dt { "Client type" } dd { "{client_record.client_type:?}" } dt { "Authentication" } dd { class: "mono", "{client_record.token_endpoint_auth_method:?}" } dt { "Grant types" } dd { class: "mono", {client_record.grant_types.join(", ")} } dt { "PKCE" } dd { if client_record.require_pkce { "Required (S256)" } else { "Not required" } } dt { "DPoP" } dd { if client_record.require_dpop { "Required" } else { "Optional" } } } }
                    TabContent { value: "security", index: 2usize, dl { class: "definition-list", dt { "Exact redirect URIs" } dd { {count_or_loading(redirect_count)} } dt { "Credential metadata records" } dd { {count_or_loading(credential_count)} } dt { "Allowed scope assignments" } dd { {count_or_loading(scope_count)} } } p { class: "field-help", "Manage the exact values in the sections below. Credential plaintext is never included in this view." } }
                    TabContent { value: "activity", index: 3usize, p { class: "field-help", "A client-scoped activity projection is not implemented. Use the realm Audit Log and filter by object type and this Client ID." } Link { class: "entity-link", to: Route::Audit { realm_id: realm_id.clone(), query: crate::routes::AuditRouteQuery { object_type: "client".into(), object_id: client_record.id.clone(), ..Default::default() } }, "Open filtered Audit Log" } }
                    TabContent { value: "raw", index: 4usize, JsonInspector { value: safe_raw, label: "Safe OAuth Client JSON".to_string() } }
                }
                if can_share { crate::features::access::AccessPanel { workspace_id: client_record.workspace_id.clone(), realm_id: realm.clone(), client_id: Some(client.clone()) } }
                crate::features::workspace_users::ClientUserAssignmentsPanel {
                    workspace_id: client_record.workspace_id.clone(),
                    client_id: client_record.id.clone(),
                    can_manage,
                }
                DestructiveActionDialog {
                    action: can_manage.then(|| removing.clone()).flatten().map(|(kind, target_id)| DestructiveAction {
                        title: if kind == "credential" { "Revoke client credential?".to_string() } else { format!("Remove {kind}?") },
                        realm: realm.clone(),
                        environment: "development".to_string(),
                        consequence: if kind == "credential" { "Only this credential is revoked; overlapping credentials remain active. The plaintext secret cannot be recovered.".to_string() } else if kind == "redirect URI" { "Authorization requests using this exact redirect URI will stop matching.".to_string() } else { "The client can no longer request this scope.".to_string() },
                        confirm_label: if kind == "credential" { "Revoke credential".to_string() } else { "Remove".to_string() },
                        target_id,
                    }),
                    on_open_change: move |open: bool| if !open { pending_removal.set(None) },
                    on_confirm: { let realm = realm.clone(); let client = client.clone(); let target = removing.clone(); move |_| { let Some((kind, target_id)) = target.clone() else { return }; let realm = realm.clone(); let client = client.clone(); spawn(async move { let result = match kind.as_str() { "credential" => revoke_client_credential(realm, client, target_id).await, "redirect URI" => remove_redirect_uri(realm, client, target_id).await, _ => remove_client_scope(realm, client, target_id).await }; match result { Ok(()) => { pending_removal.set(None); redirects.restart(); credentials.restart(); allowed_scopes.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } },
                }
                if can_manage && editing() { section { class: "panel", style: "margin-bottom: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Client settings" } }
                    form { class: "panel-body", onsubmit: { let realm = realm.clone(); let client = client.clone(); let status = client_record.status; move |event| { event.prevent_default(); let realm = realm.clone(); let client = client.clone(); let input = UpdateOAuthClientRequest { name: edit_name().trim().into(), status, require_dpop: edit_dpop() }; submitting.set(true); spawn(async move { match update_client(realm, client, input).await { Ok(_) => { editing.set(false); dirty.set(false); client_data.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } submitting.set(false); }); } },
                        div { class: "form-grid", label { class: "field", span { "Name" } input { class: "text-input", disabled: submitting(), required: true, value: edit_name, oninput: move |event| { edit_name.set(event.value()); dirty.set(true); } } } label { class: "field", span { "Sender constraint" } select { class: "select-input", disabled: submitting(), value: if edit_dpop() { "required" } else { "optional" }, onchange: move |event| { edit_dpop.set(event.value() == "required"); dirty.set(true); }, option { value: "optional", "DPoP optional" } option { value: "required", "DPoP required" } } } }
                        div { class: "form-actions", Button { r#type: "submit", disabled: submitting(), if submitting() { "Saving…" } else { "Save client" } } }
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
                        if can_manage { form { class: "toolbar", onsubmit: { let realm = realm.clone(); let client = client.clone(); move |event| { event.prevent_default(); let realm = realm.clone(); let client = client.clone(); let value = redirect().trim().to_string(); spawn(async move { match add_redirect_uri(realm, client, AddRedirectUriRequest { redirect_uri: value }).await { Ok(_) => { redirect.set(String::new()); redirects.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } },
                            input { class: "text-input", style: "flex: 1", r#type: "url", required: true, placeholder: "https://app.example/callback", value: redirect, oninput: move |event| redirect.set(event.value()) }
                            Button { r#type: "submit", "Add exact URI" }
                        } }
                        match redirects() { None => rsx! { LoadingTable { rows: 2 } }, Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }, Some(Ok(values)) if values.is_empty() => rsx! { p { class: "field-help", "No redirect URIs registered." } }, Some(Ok(values)) => rsx! { ul { for value in values { li { class: "copy-field", InlineCopy { label: "Redirect URI".to_string(), value: value.redirect_uri.clone(), mono: true } if can_manage { Button { onclick: { let id = value.id.clone(); move |_| pending_removal.set(Some(("redirect URI".into(), id.clone()))) }, "Remove" } } } } } } }
                    }
                }
                section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Credentials" }
                    if can_manage && is_confidential { Button { onclick: { let realm = realm.clone(); let client = client.clone(); move |_| { let realm = realm.clone(); let client = client.clone(); spawn(async move { match create_client_secret(realm, client, CreateClientSecretRequest { expires_at: None }).await { Ok(created) => { secret.set(OneTimeSecret::new(created.secret)); credentials.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } }, "Create secret" } }
                }
                    div { class: "panel-body",
                        if let Some(value) = secret().expose() { div { class: "alert", "data-tone": "warning", strong { "Copy this secret now. It cannot be retrieved again." } CopyField { label: "One-time client secret".to_string(), value: value.to_string() } Button { onclick: move |_| secret.write().acknowledge(), "I have stored it safely" } } }
                        if !is_confidential { p { class: "field-help", "Public clients never receive client secrets." } }
                        match credentials() { None => rsx! { LoadingTable { rows: 2 } }, Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }, Some(Ok(values)) if values.is_empty() => rsx! { p { class: "field-help", "No credential metadata." } }, Some(Ok(values)) => rsx! { div { class: "table-wrap", table { class: "data-table", caption { class: "sr-only", "Client credential metadata" } thead { tr { th { scope: "col", "Credential ID" } th { scope: "col", "Status" } th { scope: "col", "Created" } th { scope: "col", "Expires" } th { scope: "col", "Action" } } } tbody { for value in values { tr { key: "{value.id}", td { class: "mono", "{value.id}" } td { "{value.status:?}" } td { "{value.created_at}" } td { if let Some(expires) = value.expires_at { "{expires}" } else { "—" } } td { if can_manage && value.status == LifecycleStatus::Active { Button { onclick: { let id = value.id.clone(); move |_| pending_removal.set(Some(("credential".into(), id.clone()))) }, "Revoke" } } else { "—" } } } } } } } } }
                        if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                    }
                }
                section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Allowed scopes" } }
                    div { class: "panel-body",
                        if can_manage { form { class: "toolbar", onsubmit: { let realm = realm.clone(); let client = client.clone(); move |event| { event.prevent_default(); let realm = realm.clone(); let client = client.clone(); let scope = scope_id().trim().to_string(); spawn(async move { match allow_client_scope(realm, client, scope).await { Ok(_) => { scope_id.set(String::new()); allowed_scopes.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } },
                            input { class: "text-input mono", style: "flex: 1", required: true, placeholder: "scp_…", value: scope_id, oninput: move |event| scope_id.set(event.value()) }
                            Button { r#type: "submit", "Allow scope" }
                        } }
                        p { class: "field-help", "Assignments are same-realm enforced. Use the Resource Server detail to inspect stable scope IDs." }
                        match allowed_scopes() { None => rsx! { LoadingTable { rows: 2 } }, Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }, Some(Ok(page)) if page.items.is_empty() => rsx! { p { class: "field-help", "No scopes are allowed for this client." } }, Some(Ok(page)) => rsx! { ul { for value in page.items { li { class: "copy-field", span { class: "mono copy-value", "{value.scope_id}" } if can_manage { Button { onclick: { let id = value.scope_id.clone(); move |_| pending_removal.set(Some(("scope assignment".into(), id.clone()))) }, "Remove" } } } } } } }
                    }
                }
                }
            }
        }
    }
}

fn count_or_loading(value: Option<usize>) -> String {
    value
        .map(|count| count.to_string())
        .unwrap_or_else(|| "Loading…".into())
}

#[cfg(test)]
mod tests {
    use dioxus::prelude::*;
    use shared::{
        ClientAuthMethod, ClientCredentialMetadata, CreatedClientSecret, LifecycleStatus,
        OAuthClient, OAuthClientType,
    };

    use crate::{
        components::compositions::{CopyField, CopyFieldProps, JsonInspector, JsonInspectorProps},
        state::OneTimeSecret,
    };

    const SECRET: &str = "cs_live_plaintext_value";

    fn client() -> OAuthClient {
        OAuthClient {
            id: "cli_example".into(),
            realm_id: "rlm_example".into(),
            workspace_id: "wsp_example".into(),
            created_by_account_id: Some("acc_creator".into()),
            created_by_workspace_user_id: Some("wusr_creator".into()),
            name: "Backend".into(),
            client_type: OAuthClientType::Confidential,
            status: LifecycleStatus::Active,
            token_endpoint_auth_method: ClientAuthMethod::ClientSecretBasic,
            grant_types: vec!["client_credentials".into()],
            require_pkce: false,
            require_dpop: false,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-02-01T00:00:00Z".into(),
        }
    }

    fn credential() -> ClientCredentialMetadata {
        ClientCredentialMetadata {
            id: "crd_example".into(),
            client_id: "cli_example".into(),
            status: LifecycleStatus::Active,
            created_at: "2026-01-01T00:00:00Z".into(),
            expires_at: None,
            revoked_at: None,
        }
    }

    #[test]
    fn the_raw_client_inspector_has_no_field_that_could_carry_a_secret() {
        let serialized = serde_json::to_value(client()).unwrap();
        let mut fields: Vec<&str> = serialized
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "client_type",
                "created_at",
                "created_by_account_id",
                "created_by_workspace_user_id",
                "grant_types",
                "id",
                "name",
                "realm_id",
                "require_dpop",
                "require_pkce",
                "status",
                "token_endpoint_auth_method",
                "updated_at",
                "workspace_id"
            ]
        );

        // The Raw tab renders exactly this document.
        let raw = serde_json::to_string_pretty(&client()).unwrap();
        let mut dom = VirtualDom::new_with_props(
            JsonInspector,
            JsonInspectorProps {
                value: raw,
                label: "Safe OAuth Client JSON".to_string(),
            },
        );
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("cli_example"));
        assert!(!html.contains(SECRET));
        // `client_secret_basic` is a protocol method name, not a credential, and it is
        // the only reason the word appears at all.
        assert_eq!(html.matches("secret").count(), 1);
        assert!(html.contains("client_secret_basic"));
    }

    #[test]
    fn credential_metadata_describes_a_secret_without_containing_one() {
        let serialized = serde_json::to_value(credential()).unwrap();
        assert!(serialized.get("secret").is_none());
        assert!(!serialized.to_string().contains(SECRET));

        let created = CreatedClientSecret {
            credential: credential(),
            secret: SECRET.into(),
        };
        // Only the immediate creation response carries plaintext, and never to a log.
        assert!(!format!("{created:?}").contains(SECRET));
        assert!(
            serde_json::to_string(&created.credential)
                .unwrap()
                .find(SECRET)
                .is_none()
        );
    }

    #[test]
    fn a_one_time_secret_is_copyable_once_and_gone_after_acknowledgement() {
        let mut secret = OneTimeSecret::new(SECRET.into());

        let exposed = secret
            .expose()
            .expect("the creation response exposes it once");
        let mut dom = VirtualDom::new_with_props(
            CopyField,
            CopyFieldProps {
                label: "One-time client secret".to_string(),
                value: exposed.to_string(),
            },
        );
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains(SECRET), "the User must be able to copy it");
        assert!(html.contains("readonly"));

        secret.acknowledge();
        assert_eq!(secret.expose(), None);
        // Nothing survives acknowledgement, including for a later re-render.
        assert!(!format!("{secret:?}").contains(SECRET));
    }
}
