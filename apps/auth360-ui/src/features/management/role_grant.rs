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
        div { class: "p-[1.1rem]",
            match (roles(), sets()) {
                (Some(Ok(role_list)), Some(Ok(set_list))) => rsx! {
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                        label { class: "grid content-start gap-[0.38rem]",
                            span { "{crate::copy::RESOURCE_SET}" }
                            select { class: "select-input", value: selected_set, onchange: move |event| selected_set.set(event.value()),
                                option { value: "", "Choose a Resource Set…" }
                                for set in &set_list {
                                    option { key: "{set.id}", value: "{set.id}", "{set.name}" }
                                }
                            }
                        }
                        label { class: "grid content-start gap-[0.38rem]",
                            span { "Role" }
                            select { class: "select-input", value: selected_role, onchange: move |event| selected_role.set(event.value()),
                                option { value: "", "Choose a Role…" }
                                for role in &role_list {
                                    option { key: "{role.id}", value: "{role.id}", "{role.name}" }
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
                        Some(None) if !selected_set().is_empty() => rsx! { p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Could not resolve that Resource Set." } },
                        _ => rsx! {},
                    }
                    if let Some(error) = error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                    div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border",
                        Button {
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
