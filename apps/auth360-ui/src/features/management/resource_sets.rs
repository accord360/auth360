//! Resource sets and the role-grant form that requires one.
//!
//! A management role is never mapped to a User or Group without an explicit resource set: the
//! form always resolves the set first and shows what it currently covers, so an administrator
//! sees the concrete blast radius — including whether it silently widens as new resources are
//! created — before submitting (`resource-set-authorization` spec, "Assign roles over a resource
//! set").

use dioxus::prelude::*;

use crate::{
    api::identity::{
        CreateResourceSet, CreateTenantGroupRoleMapping, CreateTenantRole,
        CreateTenantUserRoleMapping, ResourceSelector, UpdateResourceSet,
        create_tenant_group_role_mapping, create_tenant_resource_set, create_tenant_role,
        create_tenant_user_role_mapping, delete_tenant_resource_set, delete_tenant_role,
        list_tenant_resource_sets, list_tenant_roles, resolve_tenant_resource_set,
        update_tenant_resource_set,
    },
    components::compositions::{ErrorState, LoadingTable},
};

/// Lists the Tenant's built-in (immutable) and custom management roles, and lets an
/// administrator define or delete a custom one. Built-in roles have no delete control here — the
/// catalog is immutable (`resource-set-authorization` spec, "Provide a built-in administration
/// role catalog").
#[component]
pub fn CustomRolesPanel(tenant_id: String) -> Element {
    let list_id = tenant_id.clone();
    let mut roles = use_server_future(move || list_tenant_roles(list_id.clone()))?;
    let mut code = use_signal(String::new);
    let mut name = use_signal(String::new);
    let mut permissions_csv = use_signal(String::new);
    let mut form_error = use_signal(|| None::<String>);
    let mut deleting = use_signal(|| None::<String>);

    rsx! {
        section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Management roles" } } div { class: "panel-body",
            form { onsubmit: {
                let tenant_id = tenant_id.clone();
                move |event: FormEvent| {
                    event.prevent_default();
                    form_error.set(None);
                    let tenant_id = tenant_id.clone();
                    let permissions = permissions_csv().split(',').map(|value| value.trim().to_owned()).filter(|value| !value.is_empty()).collect();
                    let input = CreateTenantRole { code: code().trim().to_owned(), name: name().trim().to_owned(), permissions };
                    spawn(async move {
                        match create_tenant_role(tenant_id, input).await {
                            Ok(_) => { code.set(String::new()); name.set(String::new()); permissions_csv.set(String::new()); roles.restart(); }
                            Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                        }
                    });
                }
            },
                div { class: "form-grid",
                    label { class: "field", span { "Role code" } input { class: "text-input mono", required: true, value: code, oninput: move |event| code.set(event.value()) } }
                    label { class: "field", span { "Role name" } input { class: "text-input", required: true, value: name, oninput: move |event| name.set(event.value()) } }
                    label { class: "field full", span { "Permissions (comma-separated console permission codes)" } input { class: "text-input mono", required: true, placeholder: "realm:read, client:write", value: permissions_csv, oninput: move |event| permissions_csv.set(event.value()) } }
                }
                if let Some(error) = form_error() { p { class: "error-text", role: "alert", "{error}" } }
                div { class: "form-actions", button { class: "button button-primary", r#type: "submit", "Create custom role" } }
            }
            match roles() {
                None => rsx! { LoadingTable { rows: 2 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(items)) => rsx! {
                    div { class: "table-wrap", style: "margin-top: 1rem", table { class: "data-table", thead { tr { th { "Role" } th { "Permissions" } th { "Kind" } th {} } }
                        tbody { for role in items {
                            tr { key: "{role.id}",
                                td { "{role.name}" div { class: "field-help mono", "{role.code}" } }
                                td { "{role.permissions.len()}" }
                                td { if role.built_in { "Built-in" } else { "Custom" } }
                                td {
                                    if !role.built_in {
                                        button {
                                            class: "button button-destructive",
                                            disabled: deleting().as_deref() == Some(role.id.as_str()),
                                            onclick: {
                                                let tenant_id = tenant_id.clone();
                                                let role_id = role.id.clone();
                                                move |_| {
                                                    deleting.set(Some(role_id.clone()));
                                                    let tenant_id = tenant_id.clone();
                                                    let role_id = role_id.clone();
                                                    spawn(async move {
                                                        let _ = delete_tenant_role(tenant_id, role_id).await;
                                                        roles.restart();
                                                        deleting.set(None);
                                                    });
                                                }
                                            },
                                            "Delete"
                                        }
                                    }
                                }
                            }
                        } }
                    } }
                },
            }
        } }
    }
}

#[component]
pub fn ResourceSetsPage(tenant_id: String) -> Element {
    let list_id = tenant_id.clone();
    let create_tenant_id = tenant_id.clone();
    let mut sets = use_server_future(move || list_tenant_resource_sets(list_id.clone()))?;
    let mut creating = use_signal(|| false);
    let mut name = use_signal(String::new);
    let mut description = use_signal(String::new);
    let mut kind = use_signal(|| "realm".to_string());
    let mut selector = use_signal(|| "exact".to_string());
    let mut target_id = use_signal(String::new);
    let mut form_error = use_signal(|| None::<String>);
    let mut deleting = use_signal(|| None::<String>);
    let mut editing = use_signal(|| None::<String>);
    let mut edit_name = use_signal(String::new);
    let mut edit_description = use_signal(String::new);
    let mut edit_error = use_signal(|| None::<String>);

    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "Resource sets" } p { class: "page-description", "Named collections of Tenant resources a management role can be scoped to. A role mapping always names exactly one resource set." } } }
        div { class: "page-actions",
            button { class: "button", onclick: move |_| creating.set(!creating()), if creating() { "Cancel" } else { "Create resource set" } }
        }
        if creating() {
            section { class: "panel", style: "margin: 1rem 0", div { class: "panel-header", h2 { class: "panel-title", "New resource set" } } div { class: "panel-body",
                form { onsubmit: move |event| {
                    event.prevent_default();
                    form_error.set(None);
                    let tenant_id = create_tenant_id.clone();
                    let mut resource = ResourceSelector { kind: kind(), selector: selector(), realm_id: None, client_id: None, group_id: None };
                    if selector() == "exact" {
                        let id = target_id().trim().to_owned();
                        match kind().as_str() {
                            "realm" => resource.realm_id = Some(id),
                            "client" => resource.client_id = Some(id),
                            "group" => resource.group_id = Some(id),
                            _ => {}
                        }
                    }
                    let input = CreateResourceSet {
                        name: name().trim().to_owned(),
                        description: if description().trim().is_empty() { None } else { Some(description().trim().to_owned()) },
                        resources: vec![resource],
                    };
                    spawn(async move {
                        match create_tenant_resource_set(tenant_id, input).await {
                            Ok(_) => {
                                name.set(String::new());
                                description.set(String::new());
                                target_id.set(String::new());
                                creating.set(false);
                                sets.restart();
                            }
                            Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                        }
                    });
                },
                    div { class: "form-grid",
                        label { class: "field", span { "Name" } input { class: "text-input", required: true, value: name, oninput: move |event| name.set(event.value()) } }
                        label { class: "field", span { "Description" } input { class: "text-input", value: description, oninput: move |event| description.set(event.value()) } }
                        label { class: "field",
                            span { "Resource kind" }
                            select { value: kind, onchange: move |event| kind.set(event.value()),
                                option { value: "tenant", "Tenant" }
                                option { value: "realm", "Realm" }
                                option { value: "client", "Client" }
                                option { value: "group", "Group" }
                            }
                        }
                        label { class: "field",
                            span { "Selector" }
                            select { value: selector, onchange: move |event| selector.set(event.value()),
                                option { value: "exact", "Exact resource" }
                                option { value: "all_of_kind", "All of this kind (including future ones)" }
                            }
                        }
                        if selector() == "exact" {
                            label { class: "field full", span { "Resource id" } input { class: "text-input mono", required: true, value: target_id, oninput: move |event| target_id.set(event.value()) } }
                        }
                    }
                    if let Some(error) = form_error() { p { class: "error-text", role: "alert", "{error}" } }
                    div { class: "form-actions", button { class: "button button-primary", r#type: "submit", "Create resource set" } }
                }
            } }
        }
        match sets() {
            None => rsx! { LoadingTable { rows: 3 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(items)) if items.is_empty() => rsx! { p { class: "panel-body", "No resource sets are defined." } },
            Some(Ok(items)) => rsx! {
                div { class: "table-wrap", table { class: "data-table", thead { tr { th { "Name" } th { "Resources" } th { "Revision" } th {} } }
                    tbody { for set in items {
                        tr { key: "{set.id}",
                            td { "{set.name}" if let Some(description) = &set.description { div { class: "field-help", "{description}" } } }
                            td { "{set.resources.len()}" }
                            td { class: "mono", "{set.revision}" }
                            td {
                                if !set.built_in {
                                    button {
                                        class: "button",
                                        onclick: {
                                            let set_id = set.id.clone();
                                            let current_name = set.name.clone();
                                            let current_description = set.description.clone().unwrap_or_default();
                                            move |_| {
                                                edit_error.set(None);
                                                if editing().as_deref() == Some(set_id.as_str()) {
                                                    editing.set(None);
                                                } else {
                                                    edit_name.set(current_name.clone());
                                                    edit_description.set(current_description.clone());
                                                    editing.set(Some(set_id.clone()));
                                                }
                                            }
                                        },
                                        if editing().as_deref() == Some(set.id.as_str()) { "Cancel" } else { "Edit" }
                                    }
                                    button {
                                        class: "button button-destructive",
                                        disabled: deleting().as_deref() == Some(set.id.as_str()),
                                        onclick: {
                                            let tenant_id = tenant_id.clone();
                                            let set_id = set.id.clone();
                                            move |_| {
                                                deleting.set(Some(set_id.clone()));
                                                let tenant_id = tenant_id.clone();
                                                let set_id = set_id.clone();
                                                spawn(async move {
                                                    let _ = delete_tenant_resource_set(tenant_id, set_id).await;
                                                    sets.restart();
                                                    deleting.set(None);
                                                });
                                            }
                                        },
                                        "Delete"
                                    }
                                }
                            }
                        }
                        if editing().as_deref() == Some(set.id.as_str()) {
                            tr { key: "{set.id}-edit",
                                td { colspan: "4",
                                    form { class: "inline-form", onsubmit: {
                                        let tenant_id = tenant_id.clone();
                                        let set_id = set.id.clone();
                                        let expected_revision = set.revision;
                                        move |event: FormEvent| {
                                            event.prevent_default();
                                            edit_error.set(None);
                                            let tenant_id = tenant_id.clone();
                                            let set_id = set_id.clone();
                                            let input = UpdateResourceSet {
                                                expected_revision,
                                                name: Some(edit_name().trim().to_owned()),
                                                description: if edit_description().trim().is_empty() { None } else { Some(edit_description().trim().to_owned()) },
                                                resources: None,
                                            };
                                            spawn(async move {
                                                match update_tenant_resource_set(tenant_id, set_id, input).await {
                                                    Ok(_) => { editing.set(None); sets.restart(); }
                                                    Err(error) => edit_error.set(Some(crate::state::safe_error_message(&error))),
                                                }
                                            });
                                        }
                                    },
                                        input { class: "text-input", value: edit_name, oninput: move |event| edit_name.set(event.value()) }
                                        input { class: "text-input", value: edit_description, oninput: move |event| edit_description.set(event.value()) }
                                        button { class: "button button-primary", r#type: "submit", "Save" }
                                    }
                                    if let Some(error) = edit_error() { p { class: "error-text", role: "alert", "{error}" } }
                                }
                            }
                        }
                    } }
                } }
            },
        }
        div { style: "margin-top: 1rem", CustomRolesPanel { tenant_id: tenant_id.clone() } }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RoleGrantTarget {
    User(String),
    Group(String),
}

/// The role-assignment form used from both a management User's and a Tenant Group's detail page.
/// It requires a resource set before a role can be selected, resolves that set's coverage, and
/// only then allows submission — carrying the resolved `revision` so a set that changed after
/// resolution is refused rather than silently applied to different resources.
#[component]
pub fn RoleGrantForm(
    tenant_id: String,
    target: RoleGrantTarget,
    on_granted: EventHandler<()>,
) -> Element {
    let roles_tenant = tenant_id.clone();
    let sets_tenant = tenant_id.clone();
    let roles = use_server_future(move || list_tenant_roles(roles_tenant.clone()))?;
    let sets = use_server_future(move || list_tenant_resource_sets(sets_tenant.clone()))?;
    let mut selected_role = use_signal(String::new);
    let mut selected_set = use_signal(String::new);
    let mut submitting = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    let resolve_tenant = tenant_id.clone();
    let resolve_set_id = selected_set();
    let resolution = use_resource(move || {
        let tenant_id = resolve_tenant.clone();
        let set_id = resolve_set_id.clone();
        async move {
            if set_id.is_empty() {
                None
            } else {
                resolve_tenant_resource_set(tenant_id, set_id).await.ok()
            }
        }
    });

    rsx! {
        div { class: "panel-body",
            match (roles(), sets()) {
                (Some(Ok(role_list)), Some(Ok(set_list))) => rsx! {
                    div { class: "form-grid",
                        label { class: "field",
                            span { "Resource set" }
                            select { value: selected_set, onchange: move |event| selected_set.set(event.value()),
                                option { value: "", "Choose a resource set…" }
                                for set in &set_list {
                                    option { key: "{set.id}", value: "{set.id}", "{set.name}" }
                                }
                            }
                        }
                        label { class: "field",
                            span { "Role" }
                            select { value: selected_role, onchange: move |event| selected_role.set(event.value()),
                                option { value: "", "Choose a role…" }
                                for role in &role_list {
                                    option { key: "{role.id}", value: "{role.id}", "{role.name}" }
                                }
                            }
                        }
                    }
                    match resolution() {
                        Some(Some(resolved)) => rsx! {
                            div { class: "resource-set-preview",
                                p { class: "field-help", "Covers {resolved.realm_ids.len()} Realm(s), {resolved.client_ids.len()} Client(s), {resolved.group_ids.len()} Group(s) as of revision {resolved.revision}." }
                                if resolved.widens_with_new_resources {
                                    p { class: "field-help", "This set grows automatically as new resources of that kind are created." }
                                }
                            }
                        },
                        Some(None) if !selected_set().is_empty() => rsx! { p { class: "field-help", "Could not resolve that resource set." } },
                        _ => rsx! {},
                    }
                    if let Some(error) = error() { p { class: "error-text", role: "alert", "{error}" } }
                    div { class: "form-actions",
                        button {
                            class: "button button-primary",
                            disabled: submitting() || selected_role().is_empty() || selected_set().is_empty(),
                            onclick: move |_| {
                                let Some(Some(resolved)) = resolution() else { return; };
                                submitting.set(true);
                                error.set(None);
                                let tenant_id = tenant_id.clone();
                                let role_id = selected_role();
                                let resource_set_id = selected_set();
                                let target = target.clone();
                                spawn(async move {
                                    let result = match target {
                                        RoleGrantTarget::User(user_id) => create_tenant_user_role_mapping(
                                            tenant_id,
                                            CreateTenantUserRoleMapping { user_id, role_id, resource_set_id, expected_resource_set_revision: resolved.revision },
                                        ).await.map(|_| ()),
                                        RoleGrantTarget::Group(group_id) => create_tenant_group_role_mapping(
                                            tenant_id,
                                            CreateTenantGroupRoleMapping { group_id, role_id, resource_set_id, expected_resource_set_revision: resolved.revision },
                                        ).await.map(|_| ()),
                                    };
                                    match result {
                                        Ok(()) => {
                                            selected_role.set(String::new());
                                            selected_set.set(String::new());
                                            on_granted.call(());
                                        }
                                        Err(err) => error.set(Some(crate::state::safe_error_message(&err))),
                                    }
                                    submitting.set(false);
                                });
                            },
                            if submitting() { "Assigning…" } else { "Assign role" }
                        }
                    }
                },
                (Some(Err(err)), _) | (_, Some(Err(err))) => rsx! { ErrorState { message: crate::state::safe_error_message(&err), request_id: None } },
                _ => rsx! { LoadingTable { rows: 2 } },
            }
        }
    }
}
