//! Resource sets and the custom-role composer that grants roles over them.
//!
//! A management role is never mapped to a User or Group without an explicit resource set: the
//! form always resolves the set first and shows what it currently covers, so an administrator
//! sees the concrete blast radius — including whether it silently widens as new resources are
//! created — before submitting (`resource-set-authorization` spec, "Assign roles over a resource
//! set").

use dioxus::prelude::*;

use crate::{
    api::identity::{
        CreateResourceSet, CreateTenantRole, ManagementPermissionCatalogEntry, ResourceSelector,
        UpdateResourceSet, UpdateTenantRole, create_tenant_resource_set, create_tenant_role,
        delete_tenant_resource_set, delete_tenant_role, list_management_permission_catalog,
        list_tenant_groups, list_tenant_realms, list_tenant_resource_sets, list_tenant_roles,
        update_tenant_resource_set, update_tenant_role,
    },
    components::{
        button::{Button, ButtonVariant},
        compositions::{
            ConfirmDestructiveAction, ConsoleActionRow, ConsolePageHeader, ConsolePanel,
            ErrorState, LoadingTable, StatusBadge,
        },
        input::Input,
        select::{Select, SelectOption},
    },
};

fn permission_matches(permission: &ManagementPermissionCatalogEntry, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    query.is_empty()
        || permission.code.to_ascii_lowercase().contains(&query)
        || permission.title.to_ascii_lowercase().contains(&query)
        || permission.description.to_ascii_lowercase().contains(&query)
}

/// A searchable selector for management permissions. Chosen permissions are deliberately shown
/// outside the result list so an administrator can review the pending Role without scrolling
/// through the entire catalogue again.
#[component]
fn ManagementPermissionPicker(
    entries: Vec<ManagementPermissionCatalogEntry>,
    selected: Signal<Vec<String>>,
) -> Element {
    let mut query = use_signal(String::new);
    let selected_codes = selected();
    let selected_entries: Vec<_> = entries
        .iter()
        .filter(|permission| selected_codes.contains(&permission.code))
        .collect();
    let matches: Vec<_> = entries
        .iter()
        .filter(|permission| {
            !selected_codes.contains(&permission.code) && permission_matches(permission, &query())
        })
        .collect();
    rsx! {
        div { class: "permission-picker",
            if selected_entries.is_empty() {
                p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "No management permissions selected yet." }
            } else {
                ul { class: "permission-selection", aria_label: "Selected management permissions",
                    for permission in selected_entries {
                        li { key: "selected-{permission.code}", class: "permission-chip",
                            span { class: "permission-chip-copy",
                                strong { "{permission.title}" }
                                code { "{permission.code}" }
                            }
                            button {
                                class: "permission-chip-remove",
                                r#type: "button",
                                aria_label: "Remove {permission.title}",
                                title: "Remove {permission.title}",
                                onclick: {
                                    let code = permission.code.clone();
                                    move |_| {
                                        let mut updated = selected();
                                        updated.retain(|selected_code| selected_code != &code);
                                        selected.set(updated);
                                    }
                                },
                                "×"
                            }
                        }
                    }
                }
            }
            label { class: "field permission-picker-search",
                span { "Search available permissions" }
                Input {
                    r#type: "search",
                    placeholder: "Search by permission, code, or description",
                    value: query,
                    oninput: move |event: FormEvent| query.set(event.value()),
                }
            }
            if query().trim().is_empty() {
                p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Start typing to filter the permission catalogue." }
            } else if matches.is_empty() {
                p { class: "text-text-muted text-[0.72rem] leading-[1.4]", role: "status", "No available permissions match this search." }
            } else {
                div { class: "permission-search-results", role: "listbox", aria_label: "Available management permissions",
                    for permission in matches {
                        button {
                            key: "result-{permission.code}",
                            class: if permission.composable { "permission-search-result" } else { "permission-search-result is-unavailable" },
                            r#type: "button",
                            role: "option",
                            disabled: !permission.composable,
                            onclick: {
                                let code = permission.code.clone();
                                move |_| {
                                    let mut updated = selected();
                                    updated.push(code.clone());
                                    selected.set(updated);
                                    query.set(String::new());
                                }
                            },
                            span { class: "permission-catalog-copy",
                                strong { "{permission.title}" }
                                code { "{permission.code}" }
                                span { "{permission.description}" }
                            }
                            if !permission.composable { StatusBadge { label: "Unavailable".to_string() } }
                        }
                    }
                }
            }
        }
    }
}

/// Lists the Tenant's built-in (immutable) and custom management roles, and lets an
/// administrator define or delete a custom one. Built-in roles have no delete control here — the
/// catalog is immutable (`resource-set-authorization` spec, "Provide a built-in administration
/// role catalog").
#[component]
pub fn CustomRolesPanel(tenant_id: String) -> Element {
    let list_id = tenant_id.clone();
    let catalog_id = tenant_id.clone();
    let mut roles = use_server_future(move || list_tenant_roles(list_id.clone()))?;
    let permission_catalog =
        use_server_future(move || list_management_permission_catalog(catalog_id.clone()))?;
    let mut code = use_signal(String::new);
    let mut name = use_signal(String::new);
    let mut selected_permissions = use_signal(Vec::<String>::new);
    let mut form_error = use_signal(|| None::<String>);
    let mut deleting = use_signal(|| None::<String>);
    let mut editing_role = use_signal(|| None::<String>);
    let mut edit_role_name = use_signal(String::new);
    let mut edit_role_permissions = use_signal(Vec::<String>::new);
    let mut edit_role_error = use_signal(|| None::<String>);

    rsx! {
        ConsolePanel { title: crate::copy::MANAGEMENT_ROLES.to_string(),
            form { onsubmit: {
                let tenant_id = tenant_id.clone();
                move |event: FormEvent| {
                    event.prevent_default();
                    form_error.set(None);
                    let tenant_id = tenant_id.clone();
                    let permissions = selected_permissions();
                    let input = CreateTenantRole { code: code().trim().to_owned(), name: name().trim().to_owned(), permissions };
                    spawn(async move {
                        match create_tenant_role(tenant_id, input).await {
                            Ok(_) => { code.set(String::new()); name.set(String::new()); selected_permissions.set(Vec::new()); roles.restart(); }
                            Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                        }
                    });
                }
            },
                div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                    label { class: "grid content-start gap-[0.38rem]", span { "Role code" } Input { class: "font-mono", required: true, value: code, oninput: move |event: FormEvent| code.set(event.value()) } }
                    label { class: "grid content-start gap-[0.38rem]", span { "Role name" } Input { required: true, value: name, oninput: move |event: FormEvent| name.set(event.value()) } }
                    fieldset { class: "grid content-start gap-[0.38rem] col-span-full",
                        legend { "Management Permissions" }
                        p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Select the administrative capabilities this custom Role grants. These are Auth360 management permissions, not OAuth scopes or application claims." }
                        match permission_catalog() {
                            None => rsx! { LoadingTable { rows: 3 } },
                            Some(Err(error)) => rsx! { p { class: "text-danger text-[0.76rem]", role: "alert", "{crate::state::safe_error_message(&error)}" } },
                            Some(Ok(entries)) => rsx! { ManagementPermissionPicker { entries, selected: selected_permissions } },
                        }
                    }
                }
                if let Some(error) = form_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { r#type: "submit", "Create Custom Role" } }
            }
            match roles() {
                None => rsx! { LoadingTable { rows: 2 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(items)) => rsx! {
                    div { class: "overflow-x-auto", style: "margin-top: 1rem", table { class: "data-table", thead { tr { th { "Role" } th { "Permissions" } th { "Kind" } th {} } }
                        tbody { for role in items {
                            tr { key: "{role.id}",
                                td { "{role.name}" div { class: "text-text-muted text-[0.72rem] leading-[1.4] font-mono", "{role.code}" } }
                                td { "{role.permissions.len()}" }
                                td { if role.built_in { "Built-in" } else { "Custom" } }
                                td {
                                    if !role.built_in {
                                        Button {
                                            variant: ButtonVariant::Secondary,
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
                                            title: "Delete Custom Management Role?".to_string(),
                                            target_id: role.id.clone(),
                                            consequence: "Deletion is allowed only when no User or Group mapping still grants this Role.".to_string(),
                                            disabled: deleting().as_deref() == Some(role.id.as_str()),
                                            on_confirm: {
                                                let tenant_id = tenant_id.clone();
                                                let role_id = role.id.clone();
                                                move |_: MouseEvent| {
                                                    deleting.set(Some(role_id.clone()));
                                                    let tenant_id = tenant_id.clone();
                                                    let role_id = role_id.clone();
                                                    spawn(async move {
                                                        match delete_tenant_role(tenant_id, role_id).await {
                                                            Ok(()) => roles.restart(),
                                                            Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                                                        }
                                                        deleting.set(None);
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if !role.built_in && editing_role().as_deref() == Some(role.id.as_str()) {
                                tr { key: "{role.id}-edit",
                                    td { colspan: "4",
                                        form { class: "grid grid-cols-1 sm:grid-cols-2 gap-4", onsubmit: {
                                            let tenant_id = tenant_id.clone();
                                            let role_id = role.id.clone();
                                            let expected_version = role.version;
                                            move |event: FormEvent| {
                                                event.prevent_default();
                                                edit_role_error.set(None);
                                                let tenant_id = tenant_id.clone();
                                                let role_id = role_id.clone();
                                                let input = UpdateTenantRole { expected_version, name: Some(edit_role_name().trim().to_owned()), permissions: edit_role_permissions() };
                                                spawn(async move {
                                                    match update_tenant_role(tenant_id, role_id, input).await {
                                                        Ok(_) => { editing_role.set(None); roles.restart(); }
                                                        Err(error) => edit_role_error.set(Some(crate::state::safe_error_message(&error))),
                                                    }
                                                });
                                            }
                                        },
                                            label { class: "grid content-start gap-[0.38rem]", span { "Role Name" } Input { required: true, value: edit_role_name, oninput: move |event: FormEvent| edit_role_name.set(event.value()) } }
                                            fieldset { class: "grid content-start gap-[0.38rem] col-span-full", legend { "Management Permissions" }
                                                match permission_catalog() {
                                                    Some(Ok(entries)) => rsx! { ManagementPermissionPicker { entries, selected: edit_role_permissions } },
                                                    Some(Err(error)) => rsx! { p { class: "text-danger text-[0.76rem]", role: "alert", "{crate::state::safe_error_message(&error)}" } },
                                                    None => rsx! { LoadingTable { rows: 2 } },
                                                }
                                            }
                                            div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { r#type: "submit", "Save Role" } }
                                        }
                                        if let Some(error) = edit_role_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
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

#[component]
pub fn TenantResourceSets(tenant_id: String) -> Element {
    let list_id = tenant_id.clone();
    let create_tenant_id = tenant_id.clone();
    let realm_choices_id = tenant_id.clone();
    let group_choices_id = tenant_id.clone();
    let mut sets = use_server_future(move || list_tenant_resource_sets(list_id.clone()))?;
    let realm_choices = use_server_future(move || list_tenant_realms(realm_choices_id.clone()))?;
    let group_choices = use_server_future(move || list_tenant_groups(group_choices_id.clone()))?;
    let mut creating = use_signal(|| false);
    let mut name = use_signal(String::new);
    let mut description = use_signal(String::new);
    let mut kind = use_signal(|| Some("realm".to_string()));
    let mut selector = use_signal(|| Some("exact".to_string()));
    let mut target_id = use_signal(|| None::<String>);
    let mut client_realm_id = use_signal(|| None::<String>);
    let mut form_error = use_signal(|| None::<String>);
    let mut deleting = use_signal(|| None::<String>);
    let mut editing = use_signal(|| None::<String>);
    let mut edit_name = use_signal(String::new);
    let mut edit_description = use_signal(String::new);
    let mut edit_error = use_signal(|| None::<String>);
    let mut lifecycle_error = use_signal(|| None::<String>);

    rsx! {
        ConsolePageHeader {
            title: crate::copy::RESOURCE_SETS.to_string(),
            description: "Define the Tenant coverage a management Role applies to, then assign that Role to a Management User or Management Group.".to_string(),
            eyebrow: Some("Management Authorization".to_string()),
            Button { variant: ButtonVariant::Secondary, onclick: move |_| creating.set(!creating()), if creating() { "Cancel" } else { "{crate::copy::CREATE_RESOURCE_SET}" } }
        }
        section { class: "authorization-guide", aria_label: "Authorization composition guide",
            div { class: "authorization-guide-step", span { class: "authorization-step-number", "1" } div { strong { "Create Resource Set" } p { "Choose exactly which Tenant resources a mapping covers." } } }
            div { class: "authorization-guide-step", span { class: "authorization-step-number", "2" } div { strong { "Compose a Management Role" } p { "Select the Auth360 management permissions it may use." } } }
            div { class: "authorization-guide-step", span { class: "authorization-step-number", "3" } div { strong { "Assign It" } p { "Open a Management User or Management Group to make a scoped assignment." } } }
        }
        if creating() {
            ConsolePanel { title: crate::copy::CREATE_RESOURCE_SET.to_string(),
                form { onsubmit: move |event| {
                    event.prevent_default();
                    form_error.set(None);
                    let tenant_id = create_tenant_id.clone();
                    let mut resource = ResourceSelector { kind: kind().unwrap_or_default(), selector: selector().unwrap_or_default(), realm_id: None, client_id: None, group_id: None };
                    if selector().as_deref() == Some("exact") {
                        let id = target_id().unwrap_or_default().trim().to_owned();
                        match kind().as_deref() {
                            Some("realm") => resource.realm_id = Some(id),
                            Some("client") => {
                                resource.realm_id = Some(client_realm_id().unwrap_or_default().trim().to_owned());
                                resource.client_id = Some(id);
                            }
                            Some("group") => resource.group_id = Some(id),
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
                                target_id.set(None);
                                client_realm_id.set(None);
                                creating.set(false);
                                sets.restart();
                            }
                            Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                        }
                    });
                },
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                        label { class: "grid content-start gap-[0.38rem]", span { "Name" } Input { required: true, value: name, oninput: move |event: FormEvent| name.set(event.value()) } }
                        label { class: "grid content-start gap-[0.38rem]", span { "Description" } Input { value: description, oninput: move |event: FormEvent| description.set(event.value()) } }
                        label { class: "grid content-start gap-[0.38rem]",
                            span { "Coverage Type" }
                            Select::<String> {
                                value: ReadSignal::new(kind),
                                aria_label: "Coverage Type",
                                on_value_change: move |value: Option<String>| { kind.set(value); target_id.set(None); client_realm_id.set(None); },
                                SelectOption::<String> { index: 0usize, value: "tenant".to_string(), text_value: "Tenant".to_string(), "Tenant" }
                                SelectOption::<String> { index: 1usize, value: "realm".to_string(), text_value: "Realm".to_string(), "Realm" }
                                SelectOption::<String> { index: 2usize, value: "client".to_string(), text_value: "Client".to_string(), "Client" }
                                SelectOption::<String> { index: 3usize, value: "group".to_string(), text_value: "Group".to_string(), "Group" }
                            }
                        }
                        label { class: "grid content-start gap-[0.38rem]",
                            span { "Coverage Rule" }
                            Select::<String> {
                                value: ReadSignal::new(selector),
                                aria_label: "Coverage Rule",
                                on_value_change: move |value: Option<String>| selector.set(value),
                                SelectOption::<String> { index: 0usize, value: "exact".to_string(), text_value: "One exact resource".to_string(), "One exact resource" }
                                SelectOption::<String> { index: 1usize, value: "all_of_kind".to_string(), text_value: "Every resource of this type, including future ones".to_string(), "Every resource of this type, including future ones" }
                            }
                        }
                        if selector().as_deref() == Some("exact") {
                            if kind().as_deref() == Some("tenant") {
                                p { class: "text-text-muted text-[0.72rem] leading-[1.4] col-span-full", "The current Tenant is the single exact Tenant resource; no identifier is required." }
                            } else if kind().as_deref() == Some("realm") {
                                label { class: "grid content-start gap-[0.38rem] col-span-full", span { "Realm" }
                                    match realm_choices() {
                                        Some(Ok(realms)) => rsx! {
                                            Select::<String> {
                                                value: ReadSignal::new(target_id),
                                                placeholder: "Choose a Realm…".to_string(),
                                                aria_label: "Realm",
                                                on_value_change: move |value: Option<String>| target_id.set(value),
                                                for (index , realm) in realms.into_iter().enumerate() {
                                                    SelectOption::<String> {
                                                        key: "{realm.id}",
                                                        index,
                                                        value: realm.id.clone(),
                                                        text_value: format!("{} ({})", realm.name, realm.slug),
                                                        "{realm.name} ({realm.slug})"
                                                    }
                                                }
                                            }
                                        },
                                        Some(Err(error)) => rsx! { p { class: "text-danger text-[0.76rem]", role: "alert", "{crate::state::safe_error_message(&error)}" } },
                                        None => rsx! { LoadingTable { rows: 1 } },
                                    }
                                }
                            } else if kind().as_deref() == Some("group") {
                                label { class: "grid content-start gap-[0.38rem] col-span-full", span { "Management Group" }
                                    match group_choices() {
                                        Some(Ok(groups)) => rsx! {
                                            Select::<String> {
                                                value: ReadSignal::new(target_id),
                                                placeholder: "Choose a Management Group…".to_string(),
                                                aria_label: "Management Group",
                                                on_value_change: move |value: Option<String>| target_id.set(value),
                                                for (index , group) in groups.into_iter().enumerate() {
                                                    SelectOption::<String> {
                                                        key: "{group.id}",
                                                        index,
                                                        value: group.id.clone(),
                                                        text_value: format!("{} ({})", group.name, group.slug),
                                                        "{group.name} ({group.slug})"
                                                    }
                                                }
                                            }
                                        },
                                        Some(Err(error)) => rsx! { p { class: "text-danger text-[0.76rem]", role: "alert", "{crate::state::safe_error_message(&error)}" } },
                                        None => rsx! { LoadingTable { rows: 1 } },
                                    }
                                }
                            } else {
                                label { class: "grid content-start gap-[0.38rem]", span { "Parent Realm" }
                                    match realm_choices() {
                                        Some(Ok(realms)) => rsx! {
                                            Select::<String> {
                                                value: ReadSignal::new(client_realm_id),
                                                placeholder: "Choose the Client's Realm…".to_string(),
                                                aria_label: "Parent Realm",
                                                on_value_change: move |value: Option<String>| client_realm_id.set(value),
                                                for (index , realm) in realms.into_iter().enumerate() {
                                                    SelectOption::<String> {
                                                        key: "{realm.id}",
                                                        index,
                                                        value: realm.id.clone(),
                                                        text_value: format!("{} ({})", realm.name, realm.slug),
                                                        "{realm.name} ({realm.slug})"
                                                    }
                                                }
                                            }
                                        },
                                        Some(Err(error)) => rsx! { p { class: "text-danger text-[0.76rem]", role: "alert", "{crate::state::safe_error_message(&error)}" } },
                                        None => rsx! { LoadingTable { rows: 1 } },
                                    }
                                }
                                label { class: "grid content-start gap-[0.38rem]", span { "Client ID" } Input { class: "font-mono", required: true, placeholder: "clt_…", value: target_id().unwrap_or_default(), oninput: move |event: FormEvent| target_id.set(Some(event.value())) } }
                            }
                        }
                    }
                    if let Some(error) = form_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                    ConsoleActionRow { Button { r#type: "submit", "{crate::copy::CREATE_RESOURCE_SET}" } }
                }
            }
        }
        if let Some(error) = lifecycle_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
        match sets() {
            None => rsx! { LoadingTable { rows: 3 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                            Some(Ok(items)) if items.is_empty() => rsx! { p { class: "p-[1.1rem]", "No Resource Sets are defined." } },
            Some(Ok(items)) => rsx! {
                div { class: "overflow-x-auto", table { class: "data-table", thead { tr { th { "Name" } th { "Resources" } th { "Revision" } th {} } }
                    tbody { for set in items {
                        tr { key: "{set.id}",
                            td { "{set.name}" if let Some(description) = &set.description { div { class: "text-text-muted text-[0.72rem] leading-[1.4]", "{description}" } } }
                            td { "{set.resources.len()}" }
                            td { class: "font-mono text-[0.76rem]", "{set.revision}" }
                            td {
                                if !set.built_in {
                                    Button {
                                        variant: ButtonVariant::Secondary,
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
                                    ConfirmDestructiveAction {
                                        label: "Delete Resource Set".to_string(),
                                        title: "Delete Resource Set?".to_string(),
                                        target_id: set.id.clone(),
                                        consequence: "Deletion is allowed only when no Role mapping still uses this Resource Set.".to_string(),
                                        disabled: deleting().as_deref() == Some(set.id.as_str()),
                                        on_confirm: {
                                            let tenant_id = tenant_id.clone();
                                            let set_id = set.id.clone();
                                            move |_: MouseEvent| {
                                                deleting.set(Some(set_id.clone()));
                                                let tenant_id = tenant_id.clone();
                                                let set_id = set_id.clone();
                                                spawn(async move {
                                                    match delete_tenant_resource_set(tenant_id, set_id).await {
                                                        Ok(()) => sets.restart(),
                                                        Err(error) => lifecycle_error.set(Some(crate::state::safe_error_message(&error))),
                                                    }
                                                    deleting.set(None);
                                                });
                                            }
                                        }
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
                                        Input { value: edit_name, oninput: move |event: FormEvent| edit_name.set(event.value()) }
                                        Input { value: edit_description, oninput: move |event: FormEvent| edit_description.set(event.value()) }
                                        Button { r#type: "submit", "Save" }
                                    }
                                    if let Some(error) = edit_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                                }
                            }
                        }
                    } }
                } }
            },
        }
        div { class: "management-detail", CustomRolesPanel { tenant_id: tenant_id.clone() } }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("resource_sets.rs");

    #[test]
    fn custom_roles_use_the_descriptive_permission_catalog_not_csv_input() {
        let roles = SOURCE
            .split("pub fn CustomRolesPanel")
            .nth(1)
            .and_then(|source| source.split("pub fn TenantResourceSets").next())
            .expect("custom Role composer exists");
        assert!(roles.contains("list_management_permission_catalog"));
        assert!(roles.contains("ManagementPermissionPicker"));
        let picker = SOURCE
            .split("fn ManagementPermissionPicker")
            .nth(1)
            .and_then(|source| source.split("pub fn CustomRolesPanel").next())
            .expect("searchable permission picker exists");
        assert!(picker.contains("permission.title"));
        assert!(picker.contains("permission.description"));
        assert!(picker.contains("permission.composable"));
        assert!(!roles.contains("permissions_csv"));
    }

    #[test]
    fn permission_picker_searches_and_renders_removable_selected_chips() {
        let picker = SOURCE
            .split("fn ManagementPermissionPicker")
            .nth(1)
            .and_then(|source| source.split("pub fn CustomRolesPanel").next())
            .expect("searchable permission picker exists");
        assert!(picker.contains("r#type: \"search\""));
        assert!(picker.contains("permission_matches"));
        assert!(picker.contains("permission-chip"));
        assert!(picker.contains("permission-chip-remove"));
        assert!(picker.contains("updated.retain"));
        assert!(picker.contains("disabled: !permission.composable"));
    }

    #[test]
    fn resource_set_creation_guides_coverage_then_role_then_assignment() {
        let page = SOURCE
            .split("pub fn TenantResourceSets")
            .nth(1)
            .and_then(|source| source.split("#[cfg(test)]").next())
            .expect("resource set page exists");
        assert!(page.contains("Create Resource Set"));
        assert!(page.contains("Compose a Management Role"));
        assert!(page.contains("Assign It"));
        assert!(page.contains("client_realm_id"));
        assert!(page.contains("Choose a Realm…"));
        assert!(page.contains("Choose a Management Group…"));
    }

    #[test]
    fn custom_role_lifecycle_is_revision_aware_and_confirmation_protected() {
        let roles = SOURCE
            .split("pub fn CustomRolesPanel")
            .nth(1)
            .and_then(|source| source.split("pub fn TenantResourceSets").next())
            .expect("custom Role composer exists");
        assert!(roles.contains("UpdateTenantRole"));
        assert!(roles.contains("expected_version"));
        assert!(roles.contains("ConfirmDestructiveAction"));
        assert!(roles.contains("Delete Custom Management Role?"));
    }
}
