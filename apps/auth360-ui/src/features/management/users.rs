//! Management User directory: the Tenant's own members, separate from Realm Users.
//!
//! A management User's Tenant mapping, Groups, and roles are all Tenant-scoped authority — never
//! an application identity or OAuth scope (`management-user-directory` spec). There is no way to
//! create or globally disable a management User from here: identity is established through
//! self-service signup, and "lifecycle" at Tenant scope is the mapping itself — see
//! `revoke_tenant_user_mapping`.

use dioxus::prelude::*;

use crate::{
    api::identity::{
        TenantUserRoleMapping, list_tenant_groups, list_tenant_user_role_mappings,
        list_tenant_users, revoke_tenant_user_mapping, revoke_tenant_user_role_mapping,
    },
    components::compositions::{ErrorState, LoadingTable, StatusBadge},
    features::{
        identity_console::can,
        management::resource_sets::{RoleGrantForm, RoleGrantTarget},
    },
    routes::Route,
};

#[component]
pub fn ManagementUsersPage(tenant_id: String) -> Element {
    let id = tenant_id.clone();
    let users = use_server_future(move || list_tenant_users(id.clone()))?;
    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "Management Users" } p { class: "page-description", "The global identities administering this Tenant. Distinct from Realm Users — see each Realm's own User directory for application identities." } } }
        match users() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(items)) if items.is_empty() => rsx! { p { class: "panel-body", "No management Users are mapped to this Tenant." } },
            Some(Ok(items)) => rsx! { div { class: "table-wrap", table { class: "data-table", thead { tr { th { "User" } th { "Email" } th { "Role" } th { "Lifecycle" } } }
                tbody { for user in items {
                    tr { key: "{user.mapping_id}",
                        td { Link { class: "entity-link", to: Route::TenantUser { tenant_id: tenant_id.clone(), user_id: user.user_id.clone() }, "{user.display_name}" } div { class: "field-help mono", "{user.user_id}" } }
                        td { if let Some(email) = user.email { "{email}" } else { "—" } }
                        td { "{user.membership_role}" }
                        td { StatusBadge { label: user.status, tone: "success".to_string() } }
                    }
                } }
            } } },
        }
    }
}

#[component]
pub fn ManagementUserDetailPage(tenant_id: String, user_id: String) -> Element {
    let list_tenant = tenant_id.clone();
    let roles_tenant = tenant_id.clone();
    let groups_tenant = tenant_id.clone();
    let groups_link_tenant = tenant_id.clone();
    let target_user = user_id.clone();
    let users = use_server_future(move || list_tenant_users(list_tenant.clone()))?;
    let role_mappings =
        use_server_future(move || list_tenant_user_role_mappings(roles_tenant.clone()))?;
    let groups = use_resource(move || {
        let tenant_id = groups_tenant.clone();
        let user_id = target_user.clone();
        async move {
            let summaries = list_tenant_groups(tenant_id.clone())
                .await
                .unwrap_or_default();
            let mut member_of = Vec::new();
            for summary in summaries {
                if let Ok(detail) =
                    crate::api::identity::get_tenant_group(tenant_id.clone(), summary.id.clone())
                        .await
                    && detail
                        .members
                        .iter()
                        .any(|member| member.user_id == user_id)
                {
                    member_of.push(summary);
                }
            }
            member_of
        }
    });
    let mut revoking = use_signal(|| false);
    let mut revoke_error = use_signal(|| None::<String>);
    let mut show_grant = use_signal(|| false);
    let navigator = use_navigator();
    let permissions_context = tenant_id.clone();
    let permissions = use_server_future(move || {
        crate::api::identity::tenant_context(permissions_context.clone())
    })?;
    let can_manage = permissions()
        .and_then(|result| result.ok())
        .is_some_and(|context| can(&context.permissions, "user:write"));

    let Some(Ok(users)) = users() else {
        return match users() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(Err(error)) => {
                rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }
            }
            _ => rsx! {},
        };
    };
    let Some(entry) = users.into_iter().find(|entry| entry.user_id == user_id) else {
        return rsx! { ErrorState { message: "This management User is not mapped to this Tenant.".to_string(), request_id: None } };
    };

    rsx! {
        header { class: "console-hero",
            div { p { class: "console-eyebrow", "Management User" } h1 { class: "page-title", "{entry.display_name}" } p { class: "page-description mono", if let Some(email) = &entry.email { "{email}" } else { "No email on record" } } }
            StatusBadge { label: entry.status.clone(), tone: "success".to_string() }
        }
        section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Tenant mapping" } }
            div { class: "panel-body",
                dl { class: "detail-list",
                    div { dt { "Management role" } dd { "{entry.membership_role}" } }
                    div { dt { "Joined" } dd { class: "mono", "{entry.joined_at}" } }
                }
                if can_manage {
                    div { class: "form-actions",
                        button {
                            class: "button button-destructive",
                            disabled: revoking(),
                            onclick: {
                                let tenant_id = tenant_id.clone();
                                let user_id = user_id.clone();
                                move |_| {
                                revoking.set(true);
                                revoke_error.set(None);
                                let tenant_id = tenant_id.clone();
                                let user_id = user_id.clone();
                                let navigator = navigator;
                                spawn(async move {
                                    match revoke_tenant_user_mapping(tenant_id.clone(), user_id).await {
                                        Ok(_) => {
                                            navigator.push(Route::TenantUsers { tenant_id });
                                        }
                                        Err(error) => {
                                            revoke_error.set(Some(crate::state::safe_error_message(&error)));
                                            revoking.set(false);
                                        }
                                    }
                                });
                                }
                            },
                            if revoking() { "Revoking…" } else { "Revoke Tenant membership" }
                        }
                        if let Some(error) = revoke_error() { p { class: "error-text", role: "alert", "{error}" } }
                    }
                }
            }
        }
        section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Management Groups" } }
            match groups() {
                None => rsx! { LoadingTable { rows: 2 } },
                Some(entries) if entries.is_empty() => rsx! { p { class: "panel-body", "Not a member of any management Group in this Tenant." } },
                Some(entries) => rsx! { ul { class: "chip-list", for group in entries {
                    li { key: "{group.id}", Link { class: "chip", to: Route::TenantGroup { tenant_id: groups_link_tenant.clone(), group_id: group.id.clone() }, "{group.name}" } }
                } } },
            }
        }
        section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Management roles" }
            if can_manage {
                button { class: "button", onclick: move |_| show_grant.set(!show_grant()), if show_grant() { "Cancel" } else { "Assign role" } }
            }
        }
            if show_grant() {
                RoleGrantForm {
                    tenant_id: tenant_id.clone(),
                    target: RoleGrantTarget::User(user_id.clone()),
                    on_granted: {
                        let mut role_mappings = role_mappings;
                        move |_| { show_grant.set(false); role_mappings.restart(); }
                    },
                }
            }
            match role_mappings() {
                None => rsx! { LoadingTable { rows: 2 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(mappings)) => {
                    let mine: Vec<TenantUserRoleMapping> = mappings.into_iter().filter(|mapping| mapping.user_id == entry.user_id).collect();
                    if mine.is_empty() {
                        rsx! { p { class: "panel-body", "No direct role mappings. Roles can also come from Group membership." } }
                    } else {
                        rsx! { div { class: "table-wrap", table { class: "data-table", thead { tr { th { "Role" } th { "Resource set" } th {} } }
                            tbody { for mapping in mine {
                                tr { key: "{mapping.mapping_id}",
                                    td { "{mapping.role_code}" }
                                    td { class: "mono", "{mapping.resource_set_id}" }
                                    td {
                                        if can_manage {
                                            button {
                                                class: "button button-destructive",
                                                onclick: {
                                                    let tenant_id = tenant_id.clone();
                                                    let mapping_id = mapping.mapping_id.clone();
                                                    let mut role_mappings = role_mappings;
                                                    move |_| {
                                                        let tenant_id = tenant_id.clone();
                                                        let mapping_id = mapping_id.clone();
                                                        spawn(async move {
                                                            let _ = revoke_tenant_user_role_mapping(tenant_id, mapping_id).await;
                                                            role_mappings.restart();
                                                        });
                                                    }
                                                },
                                                "Revoke"
                                            }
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
            p { class: "panel-body", "Activity history is not yet available for management Users." }
        }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("users.rs");

    /// A management User's screens are a wholly separate directory from Realm Users
    /// (`admin-console-users` req "Present one human identity model") — this file must never
    /// reference the Realm-plane shapes that would imply one is the other's profile.
    #[test]
    fn management_user_screens_never_reference_realm_user_shapes() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        for realm_shaped in [
            "RealmUserDetail",
            "realm_user_id",
            "has_active_credential",
            "claim_required",
        ] {
            assert!(
                !implementation.contains(realm_shaped),
                "management User screen must not reference Realm User shape: {realm_shaped}"
            );
        }
    }

    /// No credential material is ever rendered on a management User screen.
    #[test]
    fn no_credential_material_is_rendered() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        assert!(!implementation.to_lowercase().contains("password"));
        assert!(!implementation.to_lowercase().contains("verifier"));
    }
}
