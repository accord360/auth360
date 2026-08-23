//! Tenant Group directory: list, create, membership, and role assignment.
//!
//! A Tenant Group confers management authority only — it can never grant Client access or an
//! application role, which come only from Realm Groups in the other identity plane.

use dioxus::prelude::*;

use crate::{
    api::identity::{
        AddTenantGroupMember, CreateTenantGroup, TenantGroupRoleMapping, UpdateTenantGroup,
        add_tenant_group_member, create_tenant_group, get_tenant_group,
        list_tenant_group_role_mappings, list_tenant_groups, remove_tenant_group_member,
        revoke_tenant_group_role_mapping, update_tenant_group,
    },
    components::compositions::{ErrorState, LoadingTable, StatusBadge},
    features::{
        identity_console::DirectoryRows,
        management::resource_sets::{RoleGrantForm, RoleGrantTarget},
    },
};

#[component]
pub fn TenantGroupsPage(tenant_id: String) -> Element {
    let id = tenant_id.clone();
    let mut groups = use_server_future(move || list_tenant_groups(id.clone()))?;
    let mut creating = use_signal(|| false);
    let mut name = use_signal(String::new);
    let mut slug = use_signal(String::new);
    let mut form_error = use_signal(|| None::<String>);
    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "Management Groups" } p { class: "page-description", "Tenant Groups confer management authority only; they never grant application access." } } }
        div { class: "page-actions",
            button { class: "button", onclick: move |_| creating.set(!creating()), if creating() { "Cancel" } else { "Create Group" } }
        }
        if creating() {
            section { class: "panel", style: "margin: 1rem 0", div { class: "panel-header", h2 { class: "panel-title", "New management Group" } } div { class: "panel-body",
                form { onsubmit: move |event| {
                    event.prevent_default();
                    form_error.set(None);
                    let tenant_id = tenant_id.clone();
                    let input = CreateTenantGroup { name: name().trim().to_owned(), slug: slug().trim().to_owned(), description: None };
                    spawn(async move {
                        match create_tenant_group(tenant_id, input).await {
                            Ok(_) => { name.set(String::new()); slug.set(String::new()); creating.set(false); groups.restart(); }
                            Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                        }
                    });
                },
                    div { class: "form-grid",
                        label { class: "field", span { "Name" } input { class: "text-input", required: true, value: name, oninput: move |event| name.set(event.value()) } }
                        label { class: "field", span { "Slug" } input { class: "text-input mono", required: true, value: slug, oninput: move |event| slug.set(event.value()) } }
                    }
                    if let Some(error) = form_error() { p { class: "error-text", role: "alert", "{error}" } }
                    div { class: "form-actions", button { class: "button button-primary", r#type: "submit", "Create Group" } }
                }
            } }
        }
        match groups() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(entries)) => rsx! { DirectoryRows { entries, empty: "No management Groups are configured.".to_string() } },
        }
    }
}

#[component]
pub fn TenantGroupDetailPage(tenant_id: String, group_id: String) -> Element {
    let detail_tenant = tenant_id.clone();
    let detail_group = group_id.clone();
    let mut detail =
        use_server_future(move || get_tenant_group(detail_tenant.clone(), detail_group.clone()))?;
    let roles_tenant = tenant_id.clone();
    let mut role_mappings =
        use_server_future(move || list_tenant_group_role_mappings(roles_tenant.clone()))?;
    let mut new_member_id = use_signal(String::new);
    let mut member_error = use_signal(|| None::<String>);
    let mut adding = use_signal(|| false);
    let mut show_grant = use_signal(|| false);

    rsx! {
        match detail() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(loaded)) => {
                let group = loaded.group.clone();
                rsx! {
                    header { class: "console-hero",
                        div { p { class: "console-eyebrow", "Management Group" } h1 { class: "page-title", "{group.name}" } p { class: "page-description mono", "{group.slug}" } }
                        div {
                            StatusBadge { label: group.status.clone(), tone: "success".to_string() }
                            DisableToggle {
                                tenant_id: tenant_id.clone(),
                                group_id: group_id.clone(),
                                status: group.status.clone(),
                                revision: group.revision,
                                on_updated: move |_| detail.restart(),
                            }
                        }
                    }
                    section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Members" } }
                        div { class: "panel-body",
                            form { class: "inline-form", onsubmit: {
                                let tenant_id = tenant_id.clone();
                                let group_id = group_id.clone();
                                move |event: FormEvent| {
                                    event.prevent_default();
                                    member_error.set(None);
                                    adding.set(true);
                                    let tenant_id = tenant_id.clone();
                                    let group_id = group_id.clone();
                                    let user_id = new_member_id().trim().to_owned();
                                    spawn(async move {
                                        match add_tenant_group_member(tenant_id, group_id, AddTenantGroupMember { user_id }).await {
                                            Ok(_) => { new_member_id.set(String::new()); detail.restart(); }
                                            Err(error) => member_error.set(Some(crate::state::safe_error_message(&error))),
                                        }
                                        adding.set(false);
                                    });
                                }
                            },
                                input { class: "text-input mono", placeholder: "usr_…", value: new_member_id, oninput: move |event| new_member_id.set(event.value()) }
                                button { class: "button", r#type: "submit", disabled: adding(), "Add member" }
                            }
                            if let Some(error) = member_error() { p { class: "error-text", role: "alert", "{error}" } }
                            if loaded.members.is_empty() {
                                p { class: "panel-body", "No members yet." }
                            } else {
                                div { class: "table-wrap", table { class: "data-table", thead { tr { th { "User" } th { "Role" } th { "Tenant mapping" } th {} } }
                                    tbody { for member in loaded.members.clone() {
                                        tr { key: "{member.mapping_id}",
                                            td { "{member.display_name}" div { class: "field-help mono", "{member.user_id}" } }
                                            td { "{member.membership_role}" }
                                            td { if member.tenant_mapping_active { StatusBadge { label: "Active".to_string(), tone: "success".to_string() } } else { StatusBadge { label: "Inactive".to_string(), tone: "warning".to_string() } } }
                                            td {
                                                button {
                                                    class: "button button-destructive",
                                                    onclick: {
                                                        let tenant_id = tenant_id.clone();
                                                        let group_id = group_id.clone();
                                                        let user_id = member.user_id.clone();
                                                        move |_| {
                                                            let tenant_id = tenant_id.clone();
                                                            let group_id = group_id.clone();
                                                            let user_id = user_id.clone();
                                                            spawn(async move {
                                                                let _ = remove_tenant_group_member(tenant_id, group_id, user_id).await;
                                                                detail.restart();
                                                            });
                                                        }
                                                    },
                                                    "Remove"
                                                }
                                            }
                                        }
                                    } }
                                } }
                            }
                        }
                    }
                    section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Roles" }
                        button { class: "button", onclick: move |_| show_grant.set(!show_grant()), if show_grant() { "Cancel" } else { "Assign role" } }
                    }
                        if show_grant() {
                            RoleGrantForm {
                                tenant_id: tenant_id.clone(),
                                target: RoleGrantTarget::Group(group_id.clone()),
                                on_granted: move |_| { show_grant.set(false); role_mappings.restart(); },
                            }
                        }
                        match role_mappings() {
                            None => rsx! { LoadingTable { rows: 2 } },
                            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                            Some(Ok(mappings)) => {
                                let mine: Vec<TenantGroupRoleMapping> = mappings.into_iter().filter(|mapping| mapping.group_id == group_id).collect();
                                if mine.is_empty() {
                                    rsx! { p { class: "panel-body", "No roles assigned to this Group." } }
                                } else {
                                    rsx! { div { class: "table-wrap", table { class: "data-table", thead { tr { th { "Role" } th { "Resource set" } th {} } }
                                        tbody { for mapping in mine {
                                            tr { key: "{mapping.mapping_id}",
                                                td { "{mapping.role_code}" }
                                                td { class: "mono", "{mapping.resource_set_id}" }
                                                td {
                                                    button {
                                                        class: "button button-destructive",
                                                        onclick: {
                                                            let tenant_id = tenant_id.clone();
                                                            let mapping_id = mapping.mapping_id.clone();
                                                            move |_| {
                                                                let tenant_id = tenant_id.clone();
                                                                let mapping_id = mapping_id.clone();
                                                                spawn(async move {
                                                                    let _ = revoke_tenant_group_role_mapping(tenant_id, mapping_id).await;
                                                                    role_mappings.restart();
                                                                });
                                                            }
                                                        },
                                                        "Revoke"
                                                    }
                                                }
                                            }
                                        } }
                                    } } }
                                }
                            }
                        }
                    }
                    section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Activity" } }
                        p { class: "panel-body", "Activity history is not yet available for management Groups." }
                    }
                }
            }
        }
    }
}

#[component]
fn DisableToggle(
    tenant_id: String,
    group_id: String,
    status: String,
    revision: i64,
    on_updated: EventHandler<()>,
) -> Element {
    let mut working = use_signal(|| false);
    let next_status = if status == "active" {
        "disabled"
    } else {
        "active"
    };
    let label = if status == "active" {
        "Disable Group"
    } else {
        "Re-enable Group"
    };
    rsx! {
        button {
            class: "button",
            disabled: working(),
            onclick: {
                let tenant_id = tenant_id.clone();
                let group_id = group_id.clone();
                let next_status = next_status.to_owned();
                move |_| {
                    working.set(true);
                    let tenant_id = tenant_id.clone();
                    let group_id = group_id.clone();
                    let next_status = next_status.clone();
                    spawn(async move {
                        let _ = update_tenant_group(
                            tenant_id,
                            group_id,
                            UpdateTenantGroup { expected_revision: revision, name: None, description: None, status: Some(next_status) },
                        ).await;
                        working.set(false);
                        on_updated.call(());
                    });
                }
            },
            "{label}"
        }
    }
}
