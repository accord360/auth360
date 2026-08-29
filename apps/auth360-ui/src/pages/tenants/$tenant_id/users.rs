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
        CreateTenantInvitation, TenantUserRoleMapping, create_tenant_invitation,
        list_tenant_groups, list_tenant_user_role_mappings, list_tenant_users,
        revoke_tenant_user_mapping, revoke_tenant_user_role_mapping, tenant_context,
    },
    authz::can,
    components::{
        button::{Button, ButtonVariant},
        compositions::{ErrorState, LoadingTable, StatusBadge},
        dialog::{Dialog, DialogDescription, DialogTitle},
        input::Input,
        select::{Select, SelectOption},
    },
    features::management::role_grant::{RoleGrantForm, RoleGrantTarget},
    routes::Route,
};

fn display_timestamp(timestamp: &str) -> String {
    let without_fraction = timestamp
        .split_once('.')
        .map_or(timestamp, |(seconds, _)| seconds);
    let timestamp = without_fraction.replace('T', " ");
    format!("{} UTC", timestamp.trim_end_matches('Z'))
}

#[component]
pub fn TenantUsers(tenant_id: String) -> Element {
    let id = tenant_id.clone();
    let context_id = tenant_id.clone();
    let mut users = use_server_future(move || list_tenant_users(id.clone()))?;
    let permissions = use_server_future(move || tenant_context(context_id.clone()))?;
    let mut inviting = use_signal(|| false);
    let mut invite_email = use_signal(String::new);
    let mut invite_name = use_signal(String::new);
    let mut invite_role = use_signal(|| Some("member".to_string()));
    let mut invite_error = use_signal(|| None::<String>);
    let mut invite_result = use_signal(|| None::<String>);
    let mut submitting_invitation = use_signal(|| false);
    let can_invite = permissions()
        .and_then(|result| result.ok())
        .is_some_and(|context| can(&context.permissions, "user:write"));
    rsx! {
        header { class: "flex items-start justify-between gap-4 mb-6",
            div { class: "grid min-w-0 content-start", h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "Management Users" } p { class: "max-w-[52rem] mt-[0.35rem] text-text-muted leading-[1.5]", "The global identities administering this Tenant. Distinct from Realm Users — see each Realm's own User directory for application identities." } }
            if can_invite { div { class: "page-actions", Button { onclick: move |_| { invite_error.set(None); invite_result.set(None); inviting.set(true); }, "Invite Management User" } } }
        }
        Dialog {
            open: inviting(),
            on_open_change: move |open| {
                inviting.set(open);
                if !open { invite_error.set(None); invite_result.set(None); }
            },
            class: "invite-management-user-dialog",
            DialogTitle { "Invite Management User" }
            DialogDescription { "Invite a global management identity to this Tenant. This grants Tenant membership only; it does not create a Realm User." }
            form { class: "realm-creation-form", onsubmit: {
                let tenant_id = tenant_id.clone();
                move |event: FormEvent| {
                    event.prevent_default();
                    invite_error.set(None);
                    invite_result.set(None);
                    submitting_invitation.set(true);
                    let input = CreateTenantInvitation {
                        email: invite_email().trim().to_owned(),
                        membership_role: invite_role().unwrap_or_default(),
                        display_name: (!invite_name().trim().is_empty()).then(|| invite_name().trim().to_owned()),
                    };
                    let tenant_id = tenant_id.clone();
                    spawn(async move {
                        match create_tenant_invitation(tenant_id, input).await {
                            Ok(created) => {
                                let message = if created.status == "activated" {
                                    "Access was granted immediately because this email already belongs to a verified Management User."
                                } else {
                                    "Invitation created. The recipient will join this Tenant after verifying the invited email address."
                                };
                                invite_result.set(Some(message.to_string()));
                                invite_email.set(String::new());
                                invite_name.set(String::new());
                                invite_role.set(Some("member".to_string()));
                                users.restart();
                            }
                            Err(error) => invite_error.set(Some(crate::state::safe_error_message(&error))),
                        }
                        submitting_invitation.set(false);
                    });
                }
            },
                label { class: "grid content-start gap-[0.38rem]", span { "Email" } Input { r#type: "email", required: true, autocomplete: "email", placeholder: "admin@example.com", value: invite_email, oninput: move |event: FormEvent| invite_email.set(event.value()) } }
                label { class: "grid content-start gap-[0.38rem]", span { "Display Name (Optional)" } Input { autocomplete: "name", value: invite_name, oninput: move |event: FormEvent| invite_name.set(event.value()) } }
                label { class: "grid content-start gap-[0.38rem]", span { "Tenant Membership Role" }
                    Select::<String> {
                        value: ReadSignal::new(invite_role),
                        aria_label: "Tenant Membership Role",
                        on_value_change: move |value: Option<String>| invite_role.set(value),
                        SelectOption::<String> { index: 0usize, value: "member".to_string(), text_value: "Member".to_string(), "Member" }
                        SelectOption::<String> { index: 1usize, value: "owner".to_string(), text_value: "Owner".to_string(), "Owner" }
                    }
                    small { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Owners can administer this Tenant. Members need a scoped Role assignment to gain authority." }
                }
                if let Some(message) = invite_result() { p { class: "text-accent-strong text-[0.76rem] leading-[1.45]", role: "status", "{message}" } }
                if let Some(error) = invite_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { variant: ButtonVariant::Secondary, r#type: "button", onclick: move |_| inviting.set(false), "Close" } Button { r#type: "submit", disabled: submitting_invitation(), if submitting_invitation() { "Sending Invite…" } else { "Send Invite" } } }
            }
        }
        match users() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(items)) if items.is_empty() => rsx! { p { class: "p-[1.1rem]", "No management Users are mapped to this Tenant." } },
            Some(Ok(items)) => rsx! { div { class: "overflow-x-auto", table { class: "data-table", thead { tr { th { "User" } th { "Email" } th { "Role" } th { "Lifecycle" } } }
                tbody { for user in items {
                    tr { key: "{user.mapping_id}",
                        td { Link { class: "entity-link", to: Route::TenantUser { tenant_id: tenant_id.clone(), user_id: user.user_id.clone() }, "{user.display_name}" } div { class: "text-text-muted text-[0.72rem] leading-[1.4] font-mono", "{user.user_id}" } }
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
pub fn TenantUser(tenant_id: String, user_id: String) -> Element {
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
            div { p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-[0.1em] uppercase", "Management User" } h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "{entry.display_name}" } p { class: "max-w-[52rem] mt-[0.35rem] text-text-muted leading-[1.5] font-mono", if let Some(email) = &entry.email { "{email}" } else { "No email on record" } } }
            StatusBadge { label: entry.status.clone(), tone: "success".to_string() }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Tenant mapping" } }
            div { class: "p-[1.1rem]",
                dl { class: "definition-list",
                    dt { "Management Role" }
                    dd { class: "mapping-value", "{entry.membership_role}" }
                    dt { "Joined" }
                    dd { class: "font-mono text-[0.76rem]", "{display_timestamp(&entry.joined_at)}" }
                }
                if can_manage {
                    div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border",
                        Button {
                            variant: ButtonVariant::Destructive,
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
                            if revoking() { "Removing…" } else { "Remove From Tenant" }
                        }
                        if let Some(error) = revoke_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                    }
                }
            }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Management Groups" } }
            match groups() {
                None => rsx! { LoadingTable { rows: 2 } },
                Some(entries) if entries.is_empty() => rsx! { p { class: "p-[1.1rem]", "Not a member of any management Group in this Tenant." } },
                Some(entries) => rsx! { ul { class: "chip-list", for group in entries {
                    li { key: "{group.id}", Link { class: "chip", to: Route::TenantGroup { tenant_id: groups_link_tenant.clone(), group_id: group.id.clone() }, "{group.name}" } }
                } } },
            }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Management Roles" }
            if can_manage {
                Button { variant: ButtonVariant::Secondary, onclick: move |_| show_grant.set(!show_grant()), if show_grant() { "Cancel" } else { "Assign Role" } }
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
                        rsx! { p { class: "p-[1.1rem]", "No direct role mappings. Roles can also come from Group membership." } }
                    } else {
                        rsx! { div { class: "overflow-x-auto", table { class: "data-table", thead { tr { th { "Role" } th { "Resource Set" } th {} } }
                            tbody { for mapping in mine {
                                tr { key: "{mapping.mapping_id}",
                                    td { code { class: "mapping-code", "{mapping.role_code}" } }
                                    td { span { class: "mapping-resource font-mono text-[0.76rem]", "{mapping.resource_set_id}" } }
                                    td {
                                        if can_manage {
                                            Button {
                                                variant: ButtonVariant::Destructive,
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
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Activity" } }
            p { class: "p-[1.1rem]", "Activity history is not yet available for management Users." }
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

    #[test]
    fn management_user_mapping_uses_the_shared_definition_list() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        assert!(implementation.contains("class: \"definition-list\""));
        assert!(!implementation.contains("class: \"detail-list\""));
    }

    #[test]
    fn timestamps_are_condensed_for_human_readability() {
        assert_eq!(
            super::display_timestamp("2026-08-23T06:12:06.305560Z"),
            "2026-08-23 06:12:06 UTC"
        );
    }

    #[test]
    fn management_user_directory_invites_without_claiming_to_create_or_delete_global_users() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        assert!(implementation.contains("Invite Management User"));
        assert!(implementation.contains("create_tenant_invitation"));
        assert!(implementation.contains("Tenant membership only"));
        assert!(implementation.contains("Remove From Tenant"));
        assert!(!implementation.contains("Delete Management User"));
    }
}
