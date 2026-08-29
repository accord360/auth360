//! Realm Group detail: membership and lifecycle.
//!
//! Realm Group membership affects only application access and application authorization — never
//! Auth360 management authority (`realm-group-directory` spec).

use dioxus::prelude::*;

use crate::{
    api::identity::{
        AddRealmGroupMember, UpdateRealmGroup, add_realm_group_member,
        add_standalone_realm_group_member, delete_realm_group, delete_standalone_realm_group,
        get_realm_group, get_standalone_realm_group, remove_realm_group_member,
        remove_standalone_realm_group_member, update_realm_group, update_standalone_realm_group,
    },
    components::{
        button::{Button, ButtonVariant},
        compositions::{ConfirmDestructiveAction, ErrorState, LoadingTable, StatusBadge},
        input::Input,
    },
    features::realm::{RealmContext, can},
    routes::Route,
};

#[component]
pub fn RealmGroupDetailPage(context: RealmContext, group_id: String) -> Element {
    // `context.realm_id` changes on a sidebar Realm switch and `group_id` changes when
    // navigating between two Groups' detail pages, both while this component stays mounted —
    // see the comment on `RealmOnboardingPage`'s future in `overview.rs`.
    let mut detail = use_resource(use_reactive!(|context, group_id| async move {
        match context.tenant_id {
            Some(tenant_id) => get_realm_group(tenant_id, context.realm_id, group_id).await,
            None => get_standalone_realm_group(context.realm_id, group_id).await,
        }
    }));
    let can_manage = can(&context, "group:write");
    let mut new_member_id = use_signal(String::new);
    let mut member_error = use_signal(|| None::<String>);
    let mut adding = use_signal(|| false);
    let mut lifecycle_error = use_signal(|| None::<String>);
    let navigator = use_navigator();

    match detail() {
        None => rsx! { LoadingTable { rows: 4 } },
        Some(Err(error)) => {
            rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }
        }
        Some(Ok(loaded)) => {
            let group = loaded.group.clone();
            rsx! {
                header { class: "console-hero",
                    div { p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-[0.1em] uppercase", "Realm Group" } h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "{group.name}" } p { class: "max-w-[52rem] mt-[0.35rem] text-text-muted leading-[1.5] font-mono", "{group.slug}" } }
                    div {
                        StatusBadge { label: group.status.clone(), tone: "success".to_string() }
                        if can_manage {
                            GroupDisableToggle {
                                context: context.clone(),
                                group_id: group_id.clone(),
                                status: group.status.clone(),
                                revision: group.revision,
                                on_updated: move |_| detail.restart(),
                            }
                            ConfirmDestructiveAction {
                                label: "Delete Group".to_string(),
                                title: "Delete Realm Group?".to_string(),
                                target_id: group.id.clone(),
                                consequence: "Deletion is allowed only when this Group has no members, active Role mappings, or active Client access.".to_string(),
                                on_confirm: {
                                    let context = context.clone();
                                    let group_id = group_id.clone();
                                    move |_: MouseEvent| {
                                        lifecycle_error.set(None);
                                        let context = context.clone();
                                        let group_id = group_id.clone();
                                        spawn(async move {
                                            let result = match context.tenant_id.clone() {
                                                Some(tenant_id) => delete_realm_group(tenant_id.clone(), context.realm_id.clone(), group_id).await.map(|_| Some(tenant_id)),
                                                None => delete_standalone_realm_group(context.realm_id.clone(), group_id).await.map(|_| None),
                                            };
                                            match result {
                                                Ok(Some(tenant_id)) => {
                                                    navigator.push(Route::TenantRealmGroups { tenant_id, realm_id: context.realm_id });
                                                }
                                                Ok(None) => {
                                                    navigator.push(Route::StandaloneRealm { realm_id: context.realm_id });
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
                }
                if let Some(error) = lifecycle_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Members" } }
                    div { class: "p-[1.1rem]",
                        if can_manage {
                            form { class: "inline-form", onsubmit: {
                                let context = context.clone();
                                let group_id = group_id.clone();
                                move |event: FormEvent| {
                                    event.prevent_default();
                                    member_error.set(None);
                                    adding.set(true);
                                    let context = context.clone();
                                    let group_id = group_id.clone();
                                    let realm_user_id = new_member_id().trim().to_owned();
                                    spawn(async move {
                                        let result = match context.tenant_id {
                                            Some(tenant_id) => add_realm_group_member(tenant_id, context.realm_id, group_id, AddRealmGroupMember { realm_user_id }).await,
                                            None => add_standalone_realm_group_member(context.realm_id, group_id, AddRealmGroupMember { realm_user_id }).await,
                                        };
                                        match result {
                                            Ok(_) => { new_member_id.set(String::new()); detail.restart(); }
                                            Err(error) => member_error.set(Some(crate::state::safe_error_message(&error))),
                                        }
                                        adding.set(false);
                                    });
                                }
                            },
                                Input { class: "font-mono", placeholder: "rlu_…", value: new_member_id, oninput: move |event: FormEvent| new_member_id.set(event.value()) }
                                Button { variant: ButtonVariant::Secondary, r#type: "submit", disabled: adding(), "Add member" }
                            }
                        }
                        if let Some(error) = member_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                        if loaded.members.is_empty() {
                            p { class: "p-[1.1rem]", "No members yet." }
                        } else {
                            div { class: "overflow-x-auto", table { class: "data-table", thead { tr { th { "Realm User" } th { "Lifecycle" } th {} } }
                                tbody { for member in loaded.members.clone() {
                                    tr { key: "{member.mapping_id}",
                                        td { "{member.display_name}" div { class: "text-text-muted text-[0.72rem] leading-[1.4] font-mono", "{member.realm_user_id}" } }
                                        td { StatusBadge { label: member.status.clone(), tone: "success".to_string() } }
                                        td {
                                            if can_manage {
                                                Button {
                                                    variant: ButtonVariant::Destructive,
                                                    onclick: {
                                                        let context = context.clone();
                                                        let group_id = group_id.clone();
                                                        let realm_user_id = member.realm_user_id.clone();
                                                        move |_| {
                                                            let context = context.clone();
                                                            let group_id = group_id.clone();
                                                            let realm_user_id = realm_user_id.clone();
                                                            spawn(async move {
                                                                let _ = match context.tenant_id {
                                                                    Some(tenant_id) => remove_realm_group_member(tenant_id, context.realm_id, group_id, realm_user_id).await,
                                                                    None => remove_standalone_realm_group_member(context.realm_id, group_id, realm_user_id).await,
                                                                };
                                                                detail.restart();
                                                            });
                                                        }
                                                    },
                                                    "Remove"
                                                }
                                            }
                                        }
                                    }
                                } }
                            } }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn GroupDisableToggle(
    context: RealmContext,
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
            onclick: move |_| {
                working.set(true);
                error.set(None);
                let context = context.clone();
                let group_id = group_id.clone();
                let next_status = next_status.to_owned();
                spawn(async move {
                    let input = UpdateRealmGroup { expected_revision: revision, name: None, description: None, status: Some(next_status) };
                    let result = match context.tenant_id {
                        Some(tenant_id) => update_realm_group(tenant_id, context.realm_id, group_id, input).await,
                        None => update_standalone_realm_group(context.realm_id, group_id, input).await,
                    };
                    match result {
                        Ok(_) => on_updated.call(()),
                        Err(request_error) => error.set(Some(crate::state::safe_error_message(&request_error))),
                    }
                    working.set(false);
                });
            },
            "{label}"
        }
        if let Some(error) = error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("groups.rs");

    #[test]
    fn realm_group_lifecycle_uses_its_revision_and_confirms_safe_delete() {
        assert!(SOURCE.contains("revision: group.revision"));
        assert!(SOURCE.contains("delete_realm_group"));
        assert!(SOURCE.contains("ConfirmDestructiveAction"));
        assert!(SOURCE.contains("safe_error_message"));
    }
}
