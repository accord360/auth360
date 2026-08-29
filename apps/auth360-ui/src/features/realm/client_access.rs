//! Client access: direct and Group-derived, kept visibly separate.
//!
//! Grant/revoke against an already-existing OAuth Client (Client creation is a documented
//! backend gap — see tasks.md 12.7 — so this panel takes a Client id rather than listing Clients).
//! A revoke never targets a User's own mapping when access is actually held through a Group: the
//! resolved view names the conferring Group so the action can be routed to *that* mapping instead
//! (`admin-console-users` "Administrator removes inherited access").

use dioxus::prelude::*;

use crate::{
    api::identity::{
        client_access_listing, grant_client_access_user, resolve_client_access,
        revoke_client_access_group, revoke_client_access_user, standalone_client_access_listing,
        standalone_resolve_client_access,
    },
    components::{
        button::{Button, ButtonVariant},
        compositions::ErrorState,
        input::Input,
    },
    features::realm::{RealmContext, can},
};

#[component]
pub fn ClientAccessPanel(context: RealmContext, realm_user_id: String) -> Element {
    let mut client_id = use_signal(String::new);
    let mut looked_up = use_signal(String::new);
    let can_manage = can(&context, "client:write");

    // `context.realm_id` changes on a sidebar Realm switch, `realm_user_id` changes when
    // navigating between two Users, and `looked_up_client_id` (read from the `looked_up` local
    // signal) changes on every "Check Access" submission — all three while this component stays
    // mounted, and a plain `move ||` closure would freeze on whichever values were captured on
    // first mount. The pre-existing `move ||` version froze the looked-up client id specifically,
    // so a second "Check Access" lookup never re-fetched — see the comment on
    // `RealmOnboardingPage`'s future in `overview.rs` for the general pattern.
    let looked_up_client_id = looked_up();
    let listing = use_resource(use_reactive!(|context, looked_up_client_id| async move {
        let client_id = looked_up_client_id;
        if client_id.is_empty() {
            None
        } else {
            let result = match context.tenant_id {
                Some(tenant_id) => {
                    client_access_listing(tenant_id, context.realm_id, client_id).await
                }
                None => standalone_client_access_listing(context.realm_id, client_id).await,
            };
            Some(result)
        }
    }));

    let mut resolution = use_resource(use_reactive!(
        |context, looked_up_client_id, realm_user_id| async move {
            let client_id = looked_up_client_id;
            if client_id.is_empty() {
                None
            } else {
                let result = match context.tenant_id.clone() {
                    Some(tenant_id) => {
                        resolve_client_access(
                            tenant_id,
                            context.realm_id.clone(),
                            client_id,
                            realm_user_id,
                        )
                        .await
                    }
                    None => {
                        standalone_resolve_client_access(
                            context.realm_id.clone(),
                            client_id,
                            realm_user_id,
                        )
                        .await
                    }
                };
                Some(result)
            }
        }
    ));

    rsx! {
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Client Access" } }
            div { class: "p-[1.1rem]",
                form { class: "inline-form", onsubmit: move |event| { event.prevent_default(); looked_up.set(client_id()); },
                    Input { class: "font-mono", placeholder: "clt_… (Client id)", value: client_id, oninput: move |event: FormEvent| client_id.set(event.value()) }
                    Button { variant: ButtonVariant::Secondary, r#type: "submit", "Check Access" }
                }
                match resolution() {
                    Some(Some(Ok(resolved))) => rsx! {
                        div { class: "resource-set-preview",
                            p {
                                if resolved.has_access { "This Realm User can use this Client." } else { "This Realm User cannot use this Client." }
                            }
                            if resolved.direct {
                                p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Access is held directly." }
                            }
                            if !resolved.via_groups.is_empty() {
                                p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Also inherited via " {resolved.via_groups.len().to_string()} " Group(s) — see the listing below to remove Group-derived access." }
                            }
                        }
                        if can_manage {
                            div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border",
                                if resolved.direct {
                                    RevokeDirectButton { context: context.clone(), client_id: looked_up(), realm_user_id: realm_user_id.clone(), on_done: move |_| resolution.restart() }
                                } else {
                                    GrantDirectButton { context: context.clone(), client_id: looked_up(), realm_user_id: realm_user_id.clone(), on_done: move |_| resolution.restart() }
                                }
                            }
                        }
                    },
                    Some(Some(Err(error))) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                    Some(None) | None => rsx! {},
                }
                match listing() {
                    Some(Some(Ok(listing))) if !listing.groups.is_empty() => rsx! {
                        div { class: "overflow-x-auto", style: "margin-top: 0.5rem",
                            table { class: "data-table", thead { tr { th { "Group with access" } th { "Members" } th {} } }
                                tbody { for group in listing.groups {
                                    tr { key: "{group.mapping_id}",
                                        td { "{group.name}" }
                                        td { "{group.member_count}" }
                                        td {
                                            if can_manage {
                                                RevokeGroupButton {
                                                    context: context.clone(),
                                                    client_id: looked_up(),
                                                    realm_group_id: group.realm_group_id.clone(),
                                                    on_done: move |_| resolution.restart(),
                                                }
                                            }
                                        }
                                    }
                                } }
                            }
                        }
                    },
                    _ => rsx! {},
                }
            }
        }
    }
}

#[component]
fn GrantDirectButton(
    context: RealmContext,
    client_id: String,
    realm_user_id: String,
    on_done: EventHandler<()>,
) -> Element {
    let mut working = use_signal(|| false);
    rsx! {
        Button { disabled: working(), onclick: move |_| {
            working.set(true);
            let context = context.clone();
            let client_id = client_id.clone();
            let realm_user_id = realm_user_id.clone();
            spawn(async move {
                let _ = match context.tenant_id {
                    Some(tenant_id) => grant_client_access_user(tenant_id, context.realm_id, client_id, realm_user_id).await,
                    None => crate::api::identity::grant_standalone_client_access_user(context.realm_id, client_id, realm_user_id).await,
                };
                working.set(false);
                on_done.call(());
            });
        }, "Grant direct access" }
    }
}

#[component]
fn RevokeDirectButton(
    context: RealmContext,
    client_id: String,
    realm_user_id: String,
    on_done: EventHandler<()>,
) -> Element {
    let mut working = use_signal(|| false);
    rsx! {
        Button { variant: ButtonVariant::Destructive, disabled: working(), onclick: move |_| {
            working.set(true);
            let context = context.clone();
            let client_id = client_id.clone();
            let realm_user_id = realm_user_id.clone();
            spawn(async move {
                let _ = match context.tenant_id {
                    Some(tenant_id) => revoke_client_access_user(tenant_id, context.realm_id, client_id, realm_user_id).await,
                    None => crate::api::identity::revoke_standalone_client_access_user(context.realm_id, client_id, realm_user_id).await,
                };
                working.set(false);
                on_done.call(());
            });
        }, "Revoke direct access" }
    }
}

/// Removes access through the Group mapping that actually confers it — never the User's own
/// (nonexistent) direct mapping.
#[component]
fn RevokeGroupButton(
    context: RealmContext,
    client_id: String,
    realm_group_id: String,
    on_done: EventHandler<()>,
) -> Element {
    let mut working = use_signal(|| false);
    rsx! {
        Button { variant: ButtonVariant::Destructive, disabled: working(), onclick: move |_| {
            working.set(true);
            let context = context.clone();
            let client_id = client_id.clone();
            let realm_group_id = realm_group_id.clone();
            spawn(async move {
                let _ = match context.tenant_id {
                    Some(tenant_id) => revoke_client_access_group(tenant_id, context.realm_id, client_id, realm_group_id).await,
                    None => crate::api::identity::revoke_standalone_client_access_group(context.realm_id, client_id, realm_group_id).await,
                };
                working.set(false);
                on_done.call(());
            });
        }, "Remove from Group" }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("client_access.rs");

    /// Removing Group-derived access must call the Group-mapping revoke, never the User's own
    /// direct-mapping revoke — otherwise a no-op (or worse, an unrelated direct grant) could be
    /// deleted instead of the mapping that actually confers the access
    /// (`admin-console-users` req "Manage roles and Client assignments separately",
    /// scenario "Administrator removes inherited access").
    #[test]
    fn revoking_group_derived_access_targets_the_group_mapping_not_the_user() {
        let source = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        let revoke_group_button = source
            .split("fn RevokeGroupButton")
            .nth(1)
            .expect("RevokeGroupButton exists");
        assert!(revoke_group_button.contains("revoke_client_access_group"));
        assert!(!revoke_group_button.contains("revoke_client_access_user"));
    }

    /// The resolved view names which Groups confer access, distinctly from whether access is
    /// also held directly — an administrator must be able to see both facts, not just one.
    #[test]
    fn resolved_access_shows_direct_and_group_derived_separately() {
        let source = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        assert!(source.contains("resolved.direct"));
        assert!(source.contains("resolved.via_groups"));
    }
}
