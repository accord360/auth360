//! Resource Server and scope administration.

use dioxus::prelude::*;
use shared::{
    CollectionQuery, ConsolePermission, CreateResourceServerRequest, CreateScopeRequest,
    LifecycleStatus, TokenProfile, UpdateResourceServerRequest,
};

use crate::{
    api::server_functions::{
        create_resource, create_scope, get_resource, list_resources, list_scopes, update_resource,
    },
    components::{
        button::Button,
        compositions::{CopyField, EmptyState, ErrorState, InlineCopy, LoadingTable, StatusBadge},
    },
    routes::{RealmId, ResourceId, Route},
};

#[component]
pub fn ResourcesPage(realm_id: RealmId) -> Element {
    let can_manage =
        try_consume_context::<crate::state::WorkspaceStateContext>().is_some_and(|operator| {
            operator.permits(ConsolePermission::ResourceManage, Some(&realm_id.0))
        });
    let id = realm_id.0.clone();
    let mut resources = use_server_future(move || {
        list_resources(
            id.clone(),
            CollectionQuery {
                limit: Some(50),
                ..Default::default()
            },
        )
    })?;
    let mut creating = use_signal(|| false);
    let mut name = use_signal(String::new);
    let mut audience = use_signal(String::new);
    let mut mutation_error = use_signal(|| None::<String>);
    let create_realm_id = realm_id.0.clone();
    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "Resource Servers" } p { class: "page-description", "OAuth audiences and their scope namespaces. MCP servers and tools are not relabeled as resources until those models exist." } }
            if can_manage { div { class: "page-actions", Button { onclick: move |_| creating.set(!creating()), if creating() { "Cancel" } else { "Create resource" } } } }
        }
        if can_manage && creating() { section { class: "panel", style: "margin-bottom: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Register resource server" } }
            form { class: "panel-body", onsubmit: move |event| { event.prevent_default(); let realm = create_realm_id.clone(); let input = CreateResourceServerRequest { name: name().trim().into(), audience: audience().trim().into(), token_profile: TokenProfile::Jwt, require_dpop: false }; spawn(async move { match create_resource(realm, input).await { Ok(_) => { creating.set(false); resources.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); },
                div { class: "form-grid", label { class: "field", span { "Name" } input { class: "text-input", required: true, value: name, oninput: move |event| name.set(event.value()) } } label { class: "field", span { "OAuth audience" } input { class: "text-input mono", required: true, value: audience, oninput: move |event| audience.set(event.value()) } } }
                if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                div { class: "form-actions", Button { r#type: "submit", "Create resource" } }
            }
        } }
        section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "APIs and services" } }
            match resources() {
                None => rsx! { LoadingTable { rows: 5 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(page)) if page.items.is_empty() => rsx! { EmptyState { title: "No resource servers".to_string(), description: "Register an API audience before defining scopes.".to_string() } },
                Some(Ok(page)) => rsx! { div { class: "table-wrap", table { class: "data-table",
                    caption { class: "sr-only", "Resource Servers in this realm" }
                    thead { tr { th { scope: "col", "Resource" } th { scope: "col", "Audience" } th { scope: "col", "Token profile" } th { scope: "col", "DPoP" } th { scope: "col", "Status" } } }
                    tbody { for resource in page.items { tr { key: "{resource.id}",
                        td { Link { class: "entity-link", to: Route::ResourceDetail { realm_id: realm_id.clone(), resource_id: ResourceId(resource.id.clone()) }, "{resource.name}" } div { InlineCopy { label: "Resource Server ID".to_string(), value: resource.id.clone(), mono: true } } }
                        td { InlineCopy { label: "OAuth audience".to_string(), value: resource.audience.clone(), mono: true } }
                        td { "JWT" }
                        td { if resource.require_dpop { "Required" } else { "Optional" } }
                        td { StatusBadge { label: format!("{:?}", resource.status), tone: if resource.status == LifecycleStatus::Active { "success".to_string() } else { "danger".to_string() } } }
                    } } }
                } } },
            }
        }
    }
}

#[component]
pub fn ResourceDetailPage(realm_id: RealmId, resource_id: ResourceId) -> Element {
    let can_manage =
        try_consume_context::<crate::state::WorkspaceStateContext>().is_some_and(|operator| {
            operator.permits(ConsolePermission::ResourceManage, Some(&realm_id.0))
        });
    let realm = realm_id.0.clone();
    let resource = resource_id.0.clone();
    let mut detail = use_server_future({
        let realm = realm.clone();
        let resource = resource.clone();
        move || get_resource(realm.clone(), resource.clone())
    })?;
    let mut scopes = use_server_future({
        let realm = realm.clone();
        let resource = resource.clone();
        move || list_scopes(realm.clone(), resource.clone())
    })?;
    let mut name = use_signal(String::new);
    let mut description = use_signal(String::new);
    let mut mutation_error = use_signal(|| None::<String>);
    let mut editing = use_signal(|| false);
    let mut edit_name = use_signal(String::new);
    let mut edit_dpop = use_signal(|| false);
    match detail() {
        None => rsx! { LoadingTable { rows: 6 } },
        Some(Err(error)) => {
            rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }
        }
        Some(Ok(value)) => rsx! {
            header { class: "page-header", div { h1 { class: "page-title", "{value.name}" } p { class: "page-description", InlineCopy { label: "Resource Server ID".to_string(), value: value.id.clone(), mono: true } } } div { class: "page-actions", StatusBadge { label: format!("{:?}", value.status), tone: if value.status == LifecycleStatus::Active { "success".to_string() } else { "danger".to_string() } } if can_manage { Button { onclick: { let existing_name = value.name.clone(); let existing_dpop = value.require_dpop; move |_| { edit_name.set(existing_name.clone()); edit_dpop.set(existing_dpop); editing.set(!editing()); } }, if editing() { "Cancel" } else { "Edit resource" } } } } }
            if can_manage && editing() { section { class: "panel", style: "margin-bottom: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Resource settings" } }
                form { class: "panel-body", onsubmit: { let realm = realm.clone(); let resource = resource.clone(); let status = value.status; move |event| { event.prevent_default(); let realm = realm.clone(); let resource = resource.clone(); let input = UpdateResourceServerRequest { name: edit_name().trim().into(), status, require_dpop: edit_dpop() }; spawn(async move { match update_resource(realm, resource, input).await { Ok(_) => { editing.set(false); detail.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } },
                    div { class: "form-grid", label { class: "field", span { "Name" } input { class: "text-input", required: true, value: edit_name, oninput: move |event| edit_name.set(event.value()) } } label { class: "field", span { "Sender constraint" } select { class: "select-input", value: if edit_dpop() { "required" } else { "optional" }, onchange: move |event| edit_dpop.set(event.value() == "required"), option { value: "optional", "DPoP optional" } option { value: "required", "DPoP required" } } } }
                    div { class: "form-actions", Button { r#type: "submit", "Save resource" } }
                }
            } }
            section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Resource configuration" } } div { class: "panel-body", CopyField { label: "OAuth audience".to_string(), value: value.audience.clone() } } }
            section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Scopes" } }
                div { class: "panel-body",
                    if can_manage { form { class: "form-grid", onsubmit: { let realm = realm.clone(); let resource = resource.clone(); move |event| { event.prevent_default(); let realm = realm.clone(); let resource = resource.clone(); let input = CreateScopeRequest { name: name().trim().into(), description: description().trim().into() }; spawn(async move { match create_scope(realm, resource, input).await { Ok(_) => { name.set(String::new()); description.set(String::new()); scopes.restart(); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } }); } },
                        label { class: "field", span { "Scope name" } input { class: "text-input mono", required: true, placeholder: "transactions.read", value: name, oninput: move |event| name.set(event.value()) } }
                        label { class: "field", span { "Description" } input { class: "text-input", required: true, value: description, oninput: move |event| description.set(event.value()) } }
                        div { class: "form-actions full", Button { r#type: "submit", "Create scope" } }
                    } }
                    if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                    match scopes() { None => rsx! { LoadingTable { rows: 3 } }, Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }, Some(Ok(values)) if values.is_empty() => rsx! { p { class: "field-help", "No scopes defined." } }, Some(Ok(values)) => rsx! { div { class: "table-wrap", table { class: "data-table", caption { class: "sr-only", "Scopes owned by this Resource Server" } thead { tr { th { scope: "col", "Scope" } th { scope: "col", "Description" } th { scope: "col", "ID" } } } tbody { for scope in values { tr { key: "{scope.id}", td { InlineCopy { label: "Scope name".to_string(), value: scope.name.clone(), mono: true } } td { "{scope.description}" } td { InlineCopy { label: "Scope ID".to_string(), value: scope.id.clone(), mono: true } } } } } } } } }
                }
            }
        },
    }
}
