//! The role-assignment form shared by the management User and management Group detail pages.
//!
//! A management role is never mapped to a User or Group without an explicit resource set: the
//! form always resolves the set first and shows what it currently covers, so an administrator
//! sees the concrete blast radius — including whether it silently widens as new resources are
//! created — before submitting (`resource-set-authorization` spec, "Assign roles over a resource
//! set").

use dioxus::prelude::*;

use crate::{
    api::identity::{
        CreateTenantGroupRoleMapping, CreateTenantUserRoleMapping,
        create_tenant_group_role_mapping, create_tenant_user_role_mapping,
        list_tenant_resource_sets, list_tenant_roles, resolve_tenant_resource_set,
    },
    components::{
        button::Button,
        compositions::{ErrorState, LoadingTable},
        select::{Select, SelectOption},
    },
};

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
    let mut selected_role = use_signal(|| None::<String>);
    let mut selected_set = use_signal(|| None::<String>);
    let mut submitting = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    let resolve_tenant = tenant_id.clone();
    let resolve_set_id = selected_set();
    let resolution = use_resource(move || {
        let tenant_id = resolve_tenant.clone();
        let set_id = resolve_set_id.clone();
        async move {
            match set_id {
                Some(set_id) => resolve_tenant_resource_set(tenant_id, set_id).await.ok(),
                None => None,
            }
        }
    });

    rsx! {
        div { class: "p-[1.1rem]",
            match (roles(), sets()) {
                (Some(Ok(role_list)), Some(Ok(set_list))) => rsx! {
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                        label { class: "grid content-start gap-[0.38rem]",
                            span { "{crate::copy::RESOURCE_SET}" }
                            Select::<String> {
                                value: ReadSignal::new(selected_set),
                                placeholder: "Choose a Resource Set…".to_string(),
                                aria_label: "{crate::copy::RESOURCE_SET}",
                                on_value_change: move |value: Option<String>| selected_set.set(value),
                                for (index , set) in set_list.iter().cloned().enumerate() {
                                    SelectOption::<String> {
                                        key: "{set.id}",
                                        index,
                                        value: set.id.clone(),
                                        text_value: set.name.clone(),
                                        "{set.name}"
                                    }
                                }
                            }
                        }
                        label { class: "grid content-start gap-[0.38rem]",
                            span { "Role" }
                            Select::<String> {
                                value: ReadSignal::new(selected_role),
                                placeholder: "Choose a Role…".to_string(),
                                aria_label: "Role",
                                on_value_change: move |value: Option<String>| selected_role.set(value),
                                for (index , role) in role_list.iter().cloned().enumerate() {
                                    SelectOption::<String> {
                                        key: "{role.id}",
                                        index,
                                        value: role.id.clone(),
                                        text_value: role.name.clone(),
                                        "{role.name}"
                                    }
                                }
                            }
                        }
                    }
                    match resolution() {
                        Some(Some(resolved)) => rsx! {
                            div { class: "resource-set-preview",
                                p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "This Resource Set covers {resolved.realm_ids.len()} Realm(s), {resolved.client_ids.len()} Client(s), and {resolved.group_ids.len()} Management Group(s) at revision {resolved.revision}." }
                                if resolved.widens_with_new_resources {
                                    p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "This set grows automatically as new resources of that kind are created." }
                                }
                            }
                        },
                        Some(None) if selected_set().is_some() => rsx! { p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Could not resolve that Resource Set." } },
                        _ => rsx! {},
                    }
                    if let Some(error) = error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                    div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border",
                        Button {
                            disabled: submitting() || selected_role().is_none() || selected_set().is_none(),
                            onclick: move |_| {
                                let Some(Some(resolved)) = resolution() else { return; };
                                let Some(role_id) = selected_role() else { return; };
                                let Some(resource_set_id) = selected_set() else { return; };
                                submitting.set(true);
                                error.set(None);
                                let tenant_id = tenant_id.clone();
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
                                            selected_role.set(None);
                                            selected_set.set(None);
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
