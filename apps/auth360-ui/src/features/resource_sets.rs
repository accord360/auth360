//! Resource sets and Workspace-defined custom roles.
//!
//! A resource set decides how far an administration role reaches, so the console shows what a set
//! currently covers before an assignment is submitted, and says plainly when a set will widen on
//! its own as resources are created.

use dioxus::prelude::*;
use shared::{
    ConsolePermission, CreateResourceSetRequest, ManagementTarget, ResourceKind, ResourceSetBinding,
};

use crate::{
    api::server_functions::{
        create_resource_set, list_management_roles, list_realms, list_resource_sets,
        resolve_resource_set,
    },
    components::{
        button::Button,
        compositions::{EmptyState, ErrorState, InlineCopy, LoadingTable, StatusBadge},
    },
    state::{WorkspaceStateContext, safe_error_message},
};

fn selected_workspace() -> Option<(String, bool)> {
    let context = try_consume_context::<WorkspaceStateContext>()?;
    let value = (context.0)()?;
    let selected = value.selected_workspace?;
    let can_manage = context.permits(ConsolePermission::RoleManage, None);
    Some((selected.workspace.id.0, can_manage))
}

#[component]
pub fn ResourceSetsPage() -> Element {
    let Some((workspace_id, can_manage)) = selected_workspace() else {
        return rsx! {
            EmptyState {
                title: "Select a workspace".to_string(),
                description: "Resource sets belong to a workspace. Choose one to continue.".to_string(),
            }
        };
    };
    let list_workspace = workspace_id.clone();
    let mut sets = use_server_future(move || list_resource_sets(list_workspace.clone()))?;
    let roles_workspace = workspace_id.clone();
    let roles = use_server_future(move || list_management_roles(roles_workspace.clone()))?;
    let realm_workspace = workspace_id.clone();
    let realms = use_server_future(move || {
        list_realms(shared::CollectionQuery {
            limit: Some(100),
            ..Default::default()
        })
    })?;
    let _ = realm_workspace;

    let mut name = use_signal(String::new);
    let mut kind = use_signal(|| "realm".to_string());
    let mut exact_realm = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);

    let available_realms = realms()
        .and_then(Result::ok)
        .map(|page| page.items)
        .unwrap_or_default();

    rsx! {
        div { class: "management-detail",
            header { class: "page-header",
                div {
                    h1 { class: "page-title", "Resource sets" }
                    p { class: "page-description",
                        "A resource set names the resources an administration role covers. Assigning a role over a set grants it on every resource the set resolves to — and on nothing else."
                    }
                }
            }

            if can_manage {
                section { class: "panel",
                    div { class: "panel-header", h2 { class: "panel-title", "Create a resource set" } }
                    div { class: "panel-body",
                        form { onsubmit: move |event| {
                                event.prevent_default();
                                let binding = match kind().as_str() {
                                    "all_realms" => ResourceSetBinding::All { target_kind: ResourceKind::Realm },
                                    "all_clients" => ResourceSetBinding::All { target_kind: ResourceKind::Client },
                                    "all_groups" => ResourceSetBinding::All { target_kind: ResourceKind::Group },
                                    _ => ResourceSetBinding::Exact {
                                        target: ManagementTarget::Realm { realm_id: exact_realm() },
                                    },
                                };
                                let request = CreateResourceSetRequest {
                                    name: name().trim().into(),
                                    description: None,
                                    bindings: vec![binding],
                                };
                                let workspace = workspace_id.clone();
                                spawn(async move {
                                    match create_resource_set(workspace, request).await {
                                        Ok(_) => { name.set(String::new()); error.set(None); sets.restart(); }
                                        Err(failure) => error.set(Some(safe_error_message(&failure))),
                                    }
                                });
                            },
                            div { class: "form-grid",
                                label { class: "field",
                                    span { "Name" }
                                    input { class: "text-input", value: "{name}", maxlength: 200, required: true,
                                        oninput: move |event| name.set(event.value()) }
                                }
                                label { class: "field",
                                    span { "Covers" }
                                    select { class: "select-input", value: "{kind}",
                                        oninput: move |event| kind.set(event.value()),
                                        option { value: "realm", "One realm" }
                                        option { value: "all_realms", "Every realm in this workspace" }
                                        option { value: "all_clients", "Every client in this workspace" }
                                        option { value: "all_groups", "Every group in this workspace" }
                                    }
                                    if kind() != "realm" {
                                        span { class: "field-help", role: "status",
                                            "This set widens on its own: realms and clients created later are covered without editing it."
                                        }
                                    }
                                }
                            }
                            if kind() == "realm" {
                                label { class: "field",
                                    span { "Realm" }
                                    select { class: "select-input", value: "{exact_realm}",
                                        oninput: move |event| exact_realm.set(event.value()),
                                        option { value: "", "Select a realm" }
                                        for realm in available_realms.clone() {
                                            option { key: "{realm.id}", value: "{realm.id}", "{realm.name}" }
                                        }
                                    }
                                }
                            }
                            if let Some(message) = error() {
                                p { class: "error-text", role: "alert", "{message}" }
                            }
                            div { class: "form-actions", Button { r#type: "submit", "Create resource set" } }
                        }
                    }
                }
            }

            section { class: "panel",
                div { class: "panel-header", h2 { class: "panel-title", "Workspace resource sets" } }
                div { class: "panel-body",
                    match sets() {
                        None => rsx! { LoadingTable { rows: 3 } },
                        Some(Err(failure)) => rsx! { ErrorState { message: safe_error_message(&failure) } },
                        Some(Ok(items)) if items.is_empty() => rsx! {
                            EmptyState {
                                title: "No resource sets".to_string(),
                                description: "Create one to delegate administration over a named collection of resources.".to_string(),
                            }
                        },
                        Some(Ok(items)) => rsx! {
                            div { class: "table-wrap",
                                table { class: "data-table",
                                    caption { class: "sr-only", "Resource sets in this workspace" }
                                    thead { tr {
                                        th { scope: "col", "Name" }
                                        th { scope: "col", "Bindings" }
                                        th { scope: "col", "Kind" }
                                    } }
                                    tbody {
                                        for set in items {
                                            tr { key: "{set.id.0}",
                                                td { "{set.name}" }
                                                td { "{set.bindings.len()}" }
                                                td {
                                                    if set.built_in {
                                                        StatusBadge { label: "Built-in".to_string(), tone: "info".to_string() }
                                                    } else {
                                                        StatusBadge { label: "Custom".to_string(), tone: "muted".to_string() }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                    }
                }
            }

            section { class: "panel",
                div { class: "panel-header", h2 { class: "panel-title", "Administration roles" } }
                div { class: "panel-body",
                    p { class: "field-help",
                        "A role is a named set of permissions. A custom role may only carry permissions you already hold."
                    }
                    match roles() {
                        None => rsx! { LoadingTable { rows: 3 } },
                        Some(Err(failure)) => rsx! { ErrorState { message: safe_error_message(&failure) } },
                        Some(Ok(items)) => rsx! {
                            div { class: "table-wrap",
                                table { class: "data-table",
                                    caption { class: "sr-only", "Administration roles available in this workspace" }
                                    thead { tr {
                                        th { scope: "col", "Role" }
                                        th { scope: "col", "Permissions" }
                                        th { scope: "col", "Origin" }
                                    } }
                                    tbody {
                                        for role in items {
                                            tr { key: "{role.id.0}",
                                                td { InlineCopy { label: "role code".to_string(), value: role.code.clone() } }
                                                td { "{role.permissions.len()}" }
                                                td {
                                                    if role.built_in {
                                                        StatusBadge { label: "Built-in".to_string(), tone: "info".to_string() }
                                                    } else {
                                                        StatusBadge { label: "Workspace".to_string(), tone: "muted".to_string() }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                    }
                }
            }
        }
    }
}

/// Shows what a set resolves to before an assignment is submitted.
///
/// An administrator granting a role over a set has to see the resources it reaches; inferring them
/// from binding rules is how an over-broad grant gets made by accident.
#[component]
pub fn ResourceSetPreview(workspace_id: String, resource_set_id: String) -> Element {
    let resolved = use_server_future(move || {
        resolve_resource_set(workspace_id.clone(), resource_set_id.clone())
    })?;
    rsx! {
        match resolved() {
            None => rsx! { LoadingTable { rows: 1 } },
            Some(Err(failure)) => rsx! { ErrorState { message: safe_error_message(&failure) } },
            Some(Ok(value)) => rsx! {
                div { class: "field",
                    span { class: "field-help",
                        "This assignment will cover {value.realm_ids.len()} realm(s), {value.client_ids.len()} client(s), and {value.group_ids.len()} group(s)."
                    }
                    if value.widens_with_new_resources {
                        span { class: "field-help", role: "status",
                            "It also covers resources created later, because at least one binding matches an entire kind."
                        }
                    }
                }
            },
        }
    }
}
