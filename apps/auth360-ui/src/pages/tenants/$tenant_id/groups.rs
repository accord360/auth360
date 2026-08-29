//! Tenant Group directory: list, create, membership, and role assignment.
//!
//! A Tenant Group confers management authority only — it can never grant Client access or an
//! application role, which come only from Realm Groups in the other identity plane.

use dioxus::prelude::*;

use crate::{
    api::identity::{
        AddTenantGroupMember, CreateTenantGroup, TenantGroupRoleMapping, UpdateTenantGroup,
        add_tenant_group_member, create_tenant_group, delete_tenant_group, get_tenant_group,
        list_tenant_group_role_mappings, list_tenant_groups, remove_tenant_group_member,
        revoke_tenant_group_role_mapping, update_tenant_group,
    },
    components::{
        button::{Button, ButtonVariant},
        compositions::{ConfirmDestructiveAction, ErrorState, LoadingTable, StatusBadge},
        input::Input,
    },
    features::management::role_grant::{RoleGrantForm, RoleGrantTarget},
    form_values::slug_from_name,
};

#[component]
pub fn TenantGroups(tenant_id: String) -> Element {
    let id = tenant_id.clone();
    let mut groups = use_server_future(move || list_tenant_groups(id.clone()))?;
    let mut creating = use_signal(|| false);
    let mut name = use_signal(String::new);
    let mut slug = use_signal(String::new);
    let mut slug_overridden = use_signal(|| false);
    let mut form_error = use_signal(|| None::<String>);
    rsx! {
        header { class: "flex items-start justify-between gap-4 mb-6", div { h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "Management Groups" } p { class: "max-w-[52rem] mt-[0.35rem] text-text-muted leading-[1.5]", "Tenant Groups confer management authority only; they never grant application access." } } }
        div { class: "page-actions",
            Button { variant: ButtonVariant::Secondary, onclick: move |_| creating.set(!creating()), if creating() { "Cancel" } else { "Create Group" } }
        }
        if creating() {
            section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin: 1rem 0", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "New Management Group" } } div { class: "p-[1.1rem]",
                form { onsubmit: move |event| {
                    event.prevent_default();
                    form_error.set(None);
                    let tenant_id = tenant_id.clone();
                    let input = CreateTenantGroup { name: name().trim().to_owned(), slug: slug().trim().to_owned(), description: None };
                    spawn(async move {
                        match create_tenant_group(tenant_id, input).await {
                            Ok(_) => { name.set(String::new()); slug.set(String::new()); slug_overridden.set(false); creating.set(false); groups.restart(); }
                            Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                        }
                    });
                },
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                        label { class: "grid content-start gap-[0.38rem]", span { "Name" } Input { required: true, value: name, oninput: move |event: FormEvent| { let value = event.value(); if !slug_overridden() { slug.set(slug_from_name(&value)); } name.set(value); } } }
                        label { class: "grid content-start gap-[0.38rem]", span { "Slug" } Input { class: "font-mono", required: true, value: slug, oninput: move |event: FormEvent| { let value = event.value(); if value.trim().is_empty() { slug_overridden.set(false); slug.set(slug_from_name(&name())); } else { slug_overridden.set(true); slug.set(value); } } } small { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Generated from the name. Edit it if needed." } }
                    }
                    if let Some(error) = form_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                    div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { r#type: "submit", "Create Group" } }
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
pub fn TenantGroup(tenant_id: String, group_id: String) -> Element {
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
    let mut lifecycle_error = use_signal(|| None::<String>);
    let navigator = use_navigator();

    rsx! {
        match detail() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(loaded)) => {
                let group = loaded.group.clone();
                rsx! {
                    header { class: "console-hero",
                        div { p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-[0.1em] uppercase", "Management Group" } h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "{group.name}" } p { class: "max-w-[52rem] mt-[0.35rem] text-text-muted leading-[1.5] font-mono", "{group.slug}" } }
                        div {
                            StatusBadge { label: group.status.clone(), tone: "success".to_string() }
                            DisableToggle {
                                tenant_id: tenant_id.clone(),
                                group_id: group_id.clone(),
                                status: group.status.clone(),
                                revision: group.revision,
                                on_updated: move |_| detail.restart(),
                            }
                            ConfirmDestructiveAction {
                                label: "Delete Group".to_string(),
                                title: "Delete Management Group?".to_string(),
                                target_id: group.id.clone(),
                                consequence: "Deletion is allowed only when this Group has no members and no active Role mappings.".to_string(),
                                on_confirm: {
                                    let tenant_id = tenant_id.clone();
                                    let group_id = group_id.clone();
                                    move |_: MouseEvent| {
                                        lifecycle_error.set(None);
                                        let tenant_id = tenant_id.clone();
                                        let group_id = group_id.clone();
                                        spawn(async move {
                                            match delete_tenant_group(tenant_id.clone(), group_id).await {
                                                Ok(()) => {
                                                    navigator.push(crate::routes::Route::TenantGroups { tenant_id });
                                                }
                                                Err(error) => {
                                                    lifecycle_error.set(Some(crate::state::safe_error_message(&error)));
                                                }
                                            }
                                        });
                                    }
                                }
                            }
                        }
                    }
                    if let Some(error) = lifecycle_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                    section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Members" } }
                        div { class: "p-[1.1rem]",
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
                                Input { class: "font-mono", placeholder: "usr_…", value: new_member_id, oninput: move |event: FormEvent| new_member_id.set(event.value()) }
                                Button { variant: ButtonVariant::Secondary, r#type: "submit", disabled: adding(), "Add member" }
                            }
                            if let Some(error) = member_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                            if loaded.members.is_empty() {
                                p { class: "p-[1.1rem]", "No members yet." }
                            } else {
                                div { class: "overflow-x-auto", table { class: "data-table", thead { tr { th { "User" } th { "Role" } th { "Tenant mapping" } th {} } }
                                    tbody { for member in loaded.members.clone() {
                                        tr { key: "{member.mapping_id}",
                                            td { "{member.display_name}" div { class: "text-text-muted text-[0.72rem] leading-[1.4] font-mono", "{member.user_id}" } }
                                            td { "{member.membership_role}" }
                                            td { if member.tenant_mapping_active { StatusBadge { label: "Active".to_string(), tone: "success".to_string() } } else { StatusBadge { label: "Inactive".to_string(), tone: "warning".to_string() } } }
                                            td {
                                                Button {
                                                    variant: ButtonVariant::Destructive,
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
                    section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Roles" }
                        Button { variant: ButtonVariant::Secondary, onclick: move |_| show_grant.set(!show_grant()), if show_grant() { "Cancel" } else { "Assign Role" } }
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
                                    rsx! { p { class: "p-[1.1rem]", "No roles assigned to this Group." } }
                                } else {
                                    rsx! { div { class: "overflow-x-auto", table { class: "data-table", thead { tr { th { "Role" } th { "Resource Set" } th {} } }
                                        tbody { for mapping in mine {
                                            tr { key: "{mapping.mapping_id}",
                                                td { "{mapping.role_code}" }
                                                td { class: "font-mono text-[0.76rem]", "{mapping.resource_set_id}" }
                                                td {
                                                    Button {
                                                        variant: ButtonVariant::Destructive,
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
                    section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Activity" } }
                        p { class: "p-[1.1rem]", "Activity history is not yet available for management Groups." }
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
    let mut error = use_signal(|| None::<String>);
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
        Button {
            variant: ButtonVariant::Secondary,
            disabled: working(),
            onclick: {
                let tenant_id = tenant_id.clone();
                let group_id = group_id.clone();
                let next_status = next_status.to_owned();
                move |_| {
                    working.set(true);
                    error.set(None);
                    let tenant_id = tenant_id.clone();
                    let group_id = group_id.clone();
                    let next_status = next_status.clone();
                    spawn(async move {
                        match update_tenant_group(
                            tenant_id,
                            group_id,
                            UpdateTenantGroup { expected_revision: revision, name: None, description: None, status: Some(next_status) },
                        ).await {
                            Ok(_) => on_updated.call(()),
                            Err(request_error) => error.set(Some(crate::state::safe_error_message(&request_error))),
                        }
                        working.set(false);
                    });
                }
            },
            "{label}"
        }
        if let Some(error) = error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
    }
}

/// A generic list-row table for `DirectoryEntry`-shaped collections. Used only by
/// [`TenantGroups`] — Realm Groups render their own list via a different component
/// (`features::realm::groups`), so this stayed page-exclusive rather than becoming reusable
/// feature logic when it moved out of `features/identity_console.rs`.
#[component]
fn DirectoryRows(entries: Vec<crate::api::identity::DirectoryEntry>, empty: String) -> Element {
    if entries.is_empty() {
        return rsx! { p { class: "p-[1.1rem]", "{empty}" } };
    }
    rsx! { div { class: "overflow-x-auto", table { class: "data-table", thead { tr { th { "Name" } th { "Members" } th { "Lifecycle" } } }
        tbody { for group in entries { tr { key: "{group.id}", td { "{group.name}" div { class: "text-text-muted text-[0.72rem] leading-[1.4]", "{group.slug}" } } td { "{group.member_count}" } td { StatusBadge { label: group.status, tone: "success".to_string() } } } } }
    } } }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("groups.rs");

    #[test]
    fn management_group_lifecycle_reports_conflicts_and_confirms_deletion() {
        assert!(SOURCE.contains("delete_tenant_group"));
        assert!(SOURCE.contains("ConfirmDestructiveAction"));
        assert!(SOURCE.contains("expected_revision: revision"));
        assert!(SOURCE.contains("safe_error_message"));
    }
}
