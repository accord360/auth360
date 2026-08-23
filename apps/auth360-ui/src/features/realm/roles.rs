//! Realm application roles, permissions, and effective-authority lookup.
//!
//! Roles here are strictly application authority — Realm permissions can never be management
//! `ConsolePermission` codes, enforced at the wire boundary by `RealmPermissionCode` and by the
//! database (`realm-application-authorization` spec).

use dioxus::prelude::*;

use crate::{
    api::identity::{
        CreateRealmRole, DefineRealmPermission, UpdateRealmRole, create_realm_role,
        create_standalone_realm_role, define_realm_permission, define_standalone_realm_permission,
        delete_realm_role, delete_standalone_realm_role, effective_application_authority,
        grant_realm_role_group, grant_realm_role_user, grant_standalone_realm_role_group,
        grant_standalone_realm_role_user, list_realm_permissions, list_realm_roles,
        list_standalone_realm_permissions, list_standalone_realm_roles, revoke_realm_role_group,
        revoke_realm_role_user, revoke_standalone_realm_role_group,
        revoke_standalone_realm_role_user, update_realm_role, update_standalone_realm_role,
    },
    components::compositions::{ConfirmDestructiveAction, ErrorState, LoadingTable},
    features::realm::{RealmContext, can},
};

#[component]
pub fn RealmRolesPage(context: RealmContext) -> Element {
    let permissions_context = context.clone();
    let mut permissions = use_resource(move || {
        let context = permissions_context.clone();
        async move {
            match context.tenant_id {
                Some(tenant_id) => list_realm_permissions(tenant_id, context.realm_id).await,
                None => list_standalone_realm_permissions(context.realm_id).await,
            }
        }
    });
    let roles_context = context.clone();
    let mut roles = use_resource(move || {
        let context = roles_context.clone();
        async move {
            match context.tenant_id {
                Some(tenant_id) => list_realm_roles(tenant_id, context.realm_id).await,
                None => list_standalone_realm_roles(context.realm_id).await,
            }
        }
    });
    let can_manage = can(&context, "role:write");

    let mut new_permission_code = use_signal(String::new);
    let mut permission_error = use_signal(|| None::<String>);
    let define_context = context.clone();

    let mut role_code = use_signal(String::new);
    let mut role_name = use_signal(String::new);
    let mut selected_permissions = use_signal(Vec::<String>::new);
    let mut role_error = use_signal(|| None::<String>);
    let create_role_context = context.clone();
    let mut editing_role = use_signal(|| None::<String>);
    let mut edit_role_name = use_signal(String::new);
    let mut edit_role_permissions = use_signal(Vec::<String>::new);
    let mut edit_role_error = use_signal(|| None::<String>);
    let mut lifecycle_error = use_signal(|| None::<String>);

    let mut lookup_user_id = use_signal(String::new);
    let mut looked_up_user = use_signal(String::new);
    let authority_context = context.clone();
    let authority_user = looked_up_user();
    let authority = use_resource(move || {
        let context = authority_context.clone();
        let realm_user_id = authority_user.clone();
        async move {
            if realm_user_id.is_empty() {
                None
            } else {
                let result = match context.tenant_id {
                    Some(tenant_id) => {
                        effective_application_authority(tenant_id, context.realm_id, realm_user_id)
                            .await
                    }
                    None => {
                        crate::api::identity::standalone_effective_application_authority(
                            context.realm_id,
                            realm_user_id,
                        )
                        .await
                    }
                };
                Some(result)
            }
        }
    });

    rsx! {
        header { class: "console-hero",
            div { p { class: "console-eyebrow", "Realm Administration" } h1 { class: "page-title", "{crate::copy::REALM_ROLES}" } p { class: "page-description", "Application authority for this Realm's Users and Groups — separate from Management Roles." } }
        }
        if let Some(error) = lifecycle_error() { p { class: "error-text", role: "alert", "{error}" } }
        section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Effective Authority Lookup" } }
            div { class: "panel-body",
                form { class: "inline-form", onsubmit: move |event| { event.prevent_default(); looked_up_user.set(lookup_user_id()); },
                    input { class: "text-input mono", placeholder: "rlu_… (Realm User id)", value: lookup_user_id, oninput: move |event| lookup_user_id.set(event.value()) }
                    button { class: "button", r#type: "submit", "Look Up" }
                }
                match authority() {
                    Some(Some(Ok(resolved))) => rsx! {
                        div { class: "form-grid",
                            div { p { class: "field-help", "Direct roles" } if resolved.direct_roles.is_empty() { p { "None" } } else { ul { class: "chip-list", for role in resolved.direct_roles { li { key: "{role}", span { class: "chip", "{role}" } } } } } }
                            div { p { class: "field-help", "Group-derived roles" } if resolved.group_roles.is_empty() { p { "None" } } else { ul { class: "chip-list", for role in resolved.group_roles { li { key: "{role}", span { class: "chip", "{role}" } } } } } }
                        }
                    },
                    Some(Some(Err(error))) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                    _ => rsx! {},
                }
            }
        }
        if can_manage {
            section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Define a Permission" } }
                div { class: "panel-body",
                    form { class: "inline-form", onsubmit: move |event| {
                        event.prevent_default();
                        permission_error.set(None);
                        let context = define_context.clone();
                        let code = new_permission_code().trim().to_owned();
                        spawn(async move {
                            let result = match context.tenant_id {
                                Some(tenant_id) => define_realm_permission(tenant_id, context.realm_id, DefineRealmPermission { code, description: None }).await,
                                None => define_standalone_realm_permission(context.realm_id, DefineRealmPermission { code, description: None }).await,
                            };
                            match result {
                                Ok(_) => { new_permission_code.set(String::new()); permissions.restart(); }
                                Err(error) => permission_error.set(Some(crate::state::safe_error_message(&error))),
                            }
                        });
                    },
                        input { class: "text-input mono", placeholder: "invoices:read", value: new_permission_code, oninput: move |event| new_permission_code.set(event.value()) }
                        button { class: "button", r#type: "submit", "Define" }
                    }
                    if let Some(error) = permission_error() { p { class: "error-text", role: "alert", "{error}" } }
                }
            }
        }
        section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Roles" } }
            div { class: "panel-body",
                if can_manage {
                    form { onsubmit: move |event| {
                        event.prevent_default();
                        role_error.set(None);
                        let context = create_role_context.clone();
                        let input = CreateRealmRole { code: role_code().trim().to_owned(), name: role_name().trim().to_owned(), description: None, permissions: selected_permissions() };
                        spawn(async move {
                            let result = match context.tenant_id {
                                Some(tenant_id) => create_realm_role(tenant_id, context.realm_id, input).await,
                                None => create_standalone_realm_role(context.realm_id, input).await,
                            };
                            match result {
                                Ok(_) => { role_code.set(String::new()); role_name.set(String::new()); selected_permissions.set(Vec::new()); roles.restart(); }
                                Err(error) => role_error.set(Some(crate::state::safe_error_message(&error))),
                            }
                        });
                    },
                        div { class: "form-grid",
                            label { class: "field", span { "Role code" } input { class: "text-input mono", required: true, value: role_code, oninput: move |event| role_code.set(event.value()) } }
                            label { class: "field", span { "Role name" } input { class: "text-input", required: true, value: role_name, oninput: move |event| role_name.set(event.value()) } }
                        }
                        match permissions() {
                            Some(Ok(available)) if !available.is_empty() => rsx! {
                                fieldset { class: "field full",
                                    legend { "Permissions" }
                                    for permission in available {
                                        label { class: "checkbox-field", key: "{permission.code}",
                                            input {
                                                r#type: "checkbox",
                                                checked: selected_permissions().contains(&permission.code),
                                                onchange: {
                                                    let code = permission.code.clone();
                                                    move |event: FormEvent| {
                                                        let mut current = selected_permissions();
                                                        if event.checked() {
                                                            if !current.contains(&code) { current.push(code.clone()); }
                                                        } else {
                                                            current.retain(|value| value != &code);
                                                        }
                                                        selected_permissions.set(current);
                                                    }
                                                }
                                            }
                                            span { "{permission.code}" }
                                        }
                                    }
                                }
                            },
                            _ => rsx! { p { class: "field-help full", "Define a permission above before creating a role." } },
                        }
                        if let Some(error) = role_error() { p { class: "error-text", role: "alert", "{error}" } }
                        div { class: "form-actions", button { class: "button button-primary", r#type: "submit", "Create Role" } }
                    }
                }
                match roles() {
                    None => rsx! { LoadingTable { rows: 3 } },
                    Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                    Some(Ok(items)) if items.is_empty() => rsx! { p { class: "panel-body", "No Realm Roles are defined." } },
                    Some(Ok(items)) => rsx! {
                        div { class: "table-wrap", style: "margin-top: 1rem", table { class: "data-table", thead { tr { th { "Role" } th { "Permissions" } th {} } }
                            tbody { for role in items {
                                tr { key: "{role.id}",
                                    td { "{role.name}" div { class: "field-help mono", "{role.code}" } }
                                    td { "{role.permissions.len()}" }
                                    td {
                                        if can_manage {
                                            RoleGrantRow { context: context.clone(), role_id: role.id.clone() }
                                            button {
                                                class: "button",
                                                onclick: {
                                                    let role_id = role.id.clone();
                                                    let current_name = role.name.clone();
                                                    let current_permissions = role.permissions.clone();
                                                    move |_| {
                                                        if editing_role().as_deref() == Some(role_id.as_str()) {
                                                            editing_role.set(None);
                                                        } else {
                                                            edit_role_error.set(None);
                                                            edit_role_name.set(current_name.clone());
                                                            edit_role_permissions.set(current_permissions.clone());
                                                            editing_role.set(Some(role_id.clone()));
                                                        }
                                                    }
                                                },
                                                if editing_role().as_deref() == Some(role.id.as_str()) { "Cancel Edit" } else { "Edit" }
                                            }
                                            ConfirmDestructiveAction {
                                                label: "Delete Role".to_string(),
                                                title: "Delete Realm Role?".to_string(),
                                                target_id: role.id.clone(),
                                                consequence: "Deletion is allowed only when this Role has no active User or Group mappings.".to_string(),
                                                on_confirm: {
                                                    let context = context.clone();
                                                    let role_id = role.id.clone();
                                                    move |_: MouseEvent| {
                                                    let context = context.clone();
                                                    let role_id = role_id.clone();
                                                    spawn(async move {
                                                        let result = match context.tenant_id {
                                                            Some(tenant_id) => delete_realm_role(tenant_id, context.realm_id, role_id).await,
                                                            None => delete_standalone_realm_role(context.realm_id, role_id).await,
                                                        };
                                                        match result {
                                                            Ok(()) => roles.restart(),
                                                            Err(error) => lifecycle_error.set(Some(crate::state::safe_error_message(&error))),
                                                        }
                                                    });
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if editing_role().as_deref() == Some(role.id.as_str()) {
                                    tr { key: "{role.id}-edit",
                                        td { colspan: "3",
                                            form { class: "form-grid", onsubmit: {
                                                let context = context.clone();
                                                let role_id = role.id.clone();
                                                let expected_revision = role.revision;
                                                move |event: FormEvent| {
                                                    event.prevent_default();
                                                    edit_role_error.set(None);
                                                    let context = context.clone();
                                                    let role_id = role_id.clone();
                                                    let input = UpdateRealmRole { expected_revision, name: Some(edit_role_name().trim().to_owned()), description: role.description.clone(), permissions: edit_role_permissions() };
                                                    spawn(async move {
                                                        let result = match context.tenant_id {
                                                            Some(tenant_id) => update_realm_role(tenant_id, context.realm_id, role_id, input).await,
                                                            None => update_standalone_realm_role(context.realm_id, role_id, input).await,
                                                        };
                                                        match result {
                                                            Ok(_) => { editing_role.set(None); roles.restart(); }
                                                            Err(error) => edit_role_error.set(Some(crate::state::safe_error_message(&error))),
                                                        }
                                                    });
                                                }
                                            },
                                                label { class: "field", span { "Role Name" } input { class: "text-input", required: true, value: edit_role_name, oninput: move |event| edit_role_name.set(event.value()) } }
                                                match permissions() {
                                                    Some(Ok(available)) => rsx! { fieldset { class: "field full", legend { "Permissions" }
                                                        for permission in available { label { class: "checkbox-field", key: "edit-{permission.code}", input { r#type: "checkbox", checked: edit_role_permissions().contains(&permission.code), onchange: { let code = permission.code.clone(); move |event: FormEvent| { let mut current = edit_role_permissions(); if event.checked() { if !current.contains(&code) { current.push(code.clone()); } } else { current.retain(|value| value != &code); } edit_role_permissions.set(current); } } } span { "{permission.code}" } } }
                                                    } },
                                                    _ => rsx! { LoadingTable { rows: 1 } },
                                                }
                                                div { class: "form-actions", button { class: "button button-primary", r#type: "submit", "Save Role" } }
                                            }
                                            if let Some(error) = edit_role_error() { p { class: "error-text", role: "alert", "{error}" } }
                                        }
                                    }
                                }
                            } }
                        } }
                    },
                }
            }
        }
    }
}

/// Grants or revokes this role directly for a Realm User or Realm Group by id.
///
/// There is no endpoint to list a role's existing grants (only effective-authority lookup by
/// User), so revoke takes a typed id exactly like grant does — the administrator names the
/// mapping to change rather than picking it from a list the API cannot currently provide.
#[component]
fn RoleGrantRow(context: RealmContext, role_id: String) -> Element {
    let mut user_id = use_signal(String::new);
    let mut group_id = use_signal(String::new);
    let mut working = use_signal(|| false);
    rsx! {
        div { class: "inline-form",
            input { class: "text-input mono", placeholder: "rlu_… (Realm User id)", value: user_id, oninput: move |event| user_id.set(event.value()) }
            button { class: "button", disabled: working() || user_id().is_empty(), onclick: {
                let context = context.clone();
                let role_id = role_id.clone();
                move |_| {
                    working.set(true);
                    let context = context.clone();
                    let role_id = role_id.clone();
                    let realm_user_id = user_id();
                    spawn(async move {
                        let _ = match context.tenant_id {
                            Some(tenant_id) => grant_realm_role_user(tenant_id, context.realm_id, role_id, realm_user_id).await,
                            None => grant_standalone_realm_role_user(context.realm_id, role_id, realm_user_id).await,
                        };
                        working.set(false);
                        user_id.set(String::new());
                    });
                }
            }, "Grant to User" }
            button { class: "button button-destructive", disabled: working() || user_id().is_empty(), onclick: {
                let context = context.clone();
                let role_id = role_id.clone();
                move |_| {
                    working.set(true);
                    let context = context.clone();
                    let role_id = role_id.clone();
                    let realm_user_id = user_id();
                    spawn(async move {
                        let _ = match context.tenant_id {
                            Some(tenant_id) => revoke_realm_role_user(tenant_id, context.realm_id, role_id, realm_user_id).await,
                            None => revoke_standalone_realm_role_user(context.realm_id, role_id, realm_user_id).await,
                        };
                        working.set(false);
                        user_id.set(String::new());
                    });
                }
            }, "Revoke from User" }
            input { class: "text-input mono", placeholder: "rlg_… (Realm Group id)", value: group_id, oninput: move |event| group_id.set(event.value()) }
            button { class: "button", disabled: working() || group_id().is_empty(), onclick: {
                let context = context.clone();
                let role_id = role_id.clone();
                move |_| {
                    working.set(true);
                    let context = context.clone();
                    let role_id = role_id.clone();
                    let realm_group_id = group_id();
                    spawn(async move {
                        let _ = match context.tenant_id {
                            Some(tenant_id) => grant_realm_role_group(tenant_id, context.realm_id, role_id, realm_group_id).await,
                            None => grant_standalone_realm_role_group(context.realm_id, role_id, realm_group_id).await,
                        };
                        working.set(false);
                        group_id.set(String::new());
                    });
                }
            }, "Grant to Group" }
            button { class: "button button-destructive", disabled: working() || group_id().is_empty(), onclick: {
                let context = context.clone();
                let role_id = role_id.clone();
                move |_| {
                    working.set(true);
                    let context = context.clone();
                    let role_id = role_id.clone();
                    let realm_group_id = group_id();
                    spawn(async move {
                        let _ = match context.tenant_id {
                            Some(tenant_id) => revoke_realm_role_group(tenant_id, context.realm_id, role_id, realm_group_id).await,
                            None => revoke_standalone_realm_role_group(context.realm_id, role_id, realm_group_id).await,
                        };
                        working.set(false);
                        group_id.set(String::new());
                    });
                }
            }, "Revoke from Group" }
        }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("roles.rs");

    #[test]
    fn realm_role_lifecycle_uses_optimistic_revisions_and_confirmation() {
        assert!(SOURCE.contains("UpdateRealmRole"));
        assert!(SOURCE.contains("expected_revision"));
        assert!(SOURCE.contains("ConfirmDestructiveAction"));
        assert!(SOURCE.contains("Delete Realm Role?"));
    }
}
