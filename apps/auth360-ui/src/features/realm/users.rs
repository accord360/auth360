//! Realm User detail: identifiers, credential/recovery state, lifecycle.
//!
//! A Realm User's credential is never set directly by an administrator — a `claim_required` User
//! (migrated, or created here without a password) can only be moved forward by starting a
//! recovery flow the User themselves completes (`realm-user-directory` spec, "Require credential
//! recovery for migrated Realm subjects"). There is deliberately no password-set control here.

use dioxus::prelude::*;

use crate::{
    api::identity::{
        AddRealmIdentifier, UpdateRealmUser, add_realm_user_identifier,
        add_standalone_realm_user_identifier, get_realm_user, get_standalone_realm_user,
        start_realm_user_recovery, start_standalone_realm_user_recovery, update_realm_user,
        update_standalone_realm_user,
    },
    components::{
        button::{Button, ButtonVariant},
        compositions::{ErrorState, LoadingTable, StatusBadge},
        input::Input,
    },
    features::realm::{RealmContext, can, client_access::ClientAccessPanel},
};

#[component]
pub fn RealmUserDetailPage(context: RealmContext, realm_user_id: String) -> Element {
    // `context.realm_id` changes on a sidebar Realm switch and `realm_user_id` changes when
    // navigating between two Users' detail pages, both while this component stays mounted — see
    // the comment on `RealmOnboardingPage`'s future in `overview.rs`.
    let mut detail = use_resource(use_reactive!(|context, realm_user_id| async move {
        match context.tenant_id {
            Some(tenant_id) => get_realm_user(tenant_id, context.realm_id, realm_user_id).await,
            None => get_standalone_realm_user(context.realm_id, realm_user_id).await,
        }
    }));
    let can_manage = can(&context, "user:write");

    let mut identifier_value = use_signal(String::new);
    let mut identifier_error = use_signal(|| None::<String>);
    let mut adding_identifier = use_signal(|| false);
    let mut recovery_message = use_signal(|| None::<String>);
    let mut starting_recovery = use_signal(|| false);

    match detail() {
        None => rsx! { LoadingTable { rows: 4 } },
        Some(Err(error)) => {
            rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }
        }
        Some(Ok(user)) => rsx! {
            header { class: "console-hero",
                div { p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-[0.1em] uppercase", "Realm User" } h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "{user.display_name}" } p { class: "max-w-[52rem] mt-[0.35rem] text-text-muted leading-[1.5] font-mono", "{user.id}" } }
                div {
                    StatusBadge { label: user.status.clone(), tone: "success".to_string() }
                    if can_manage {
                        LifecycleToggle {
                            context: context.clone(),
                            realm_user_id: realm_user_id.clone(),
                            status: user.status.clone(),
                            revision: user.revision,
                            on_updated: move |_| detail.restart(),
                        }
                    }
                }
            }
            section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Credential" } }
                div { class: "p-[1.1rem]",
                    if user.has_active_credential {
                        p { "This Realm User has an active credential." }
                    } else {
                        p { "No usable credential — sign-in is blocked until recovery is completed." }
                    }
                    if can_manage {
                        Button {
                            variant: ButtonVariant::Secondary,
                            disabled: starting_recovery(),
                            onclick: {
                                let context = context.clone();
                                let realm_user_id = realm_user_id.clone();
                                move |_| {
                                    starting_recovery.set(true);
                                    recovery_message.set(None);
                                    let context = context.clone();
                                    let realm_user_id = realm_user_id.clone();
                                    spawn(async move {
                                        let result = match context.tenant_id {
                                            Some(tenant_id) => start_realm_user_recovery(tenant_id, context.realm_id, realm_user_id).await,
                                            None => start_standalone_realm_user_recovery(context.realm_id, realm_user_id).await,
                                        };
                                        match result {
                                            Ok(started) => {
                                                let delivery = match started.delivery {
                                                    crate::api::identity::RealmUserDeliveryStatus::Sent => "delivered",
                                                    crate::api::identity::RealmUserDeliveryStatus::Failed => "not delivered — resend to retry",
                                                };
                                                recovery_message.set(Some(format!("Recovery link {delivery}, valid for {} seconds.", started.expires_in_seconds)));
                                            }
                                            Err(error) => recovery_message.set(Some(crate::state::safe_error_message(&error))),
                                        }
                                        starting_recovery.set(false);
                                    });
                                }
                            },
                            if starting_recovery() { "Starting…" } else { "Start credential recovery" }
                        }
                    }
                    if let Some(message) = recovery_message() { p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "{message}" } }
                }
            }
            section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Identifiers" } }
                div { class: "p-[1.1rem]",
                    ul { class: "chip-list", for identifier in user.identifiers.clone() {
                        li { key: "{identifier.id}",
                            span { class: "chip", "{identifier.value}" }
                            if identifier.is_primary { StatusBadge { label: "Primary".to_string(), tone: "success".to_string() } }
                            if !identifier.verified { StatusBadge { label: "Unverified".to_string(), tone: "warning".to_string() } }
                        }
                    } }
                    if can_manage {
                        form { class: "inline-form", onsubmit: {
                            let context = context.clone();
                            let realm_user_id = realm_user_id.clone();
                            move |event: FormEvent| {
                                event.prevent_default();
                                identifier_error.set(None);
                                adding_identifier.set(true);
                                let context = context.clone();
                                let realm_user_id = realm_user_id.clone();
                                let value = identifier_value().trim().to_owned();
                                spawn(async move {
                                    let input = AddRealmIdentifier { kind: "email".to_owned(), value };
                                    let result = match context.tenant_id {
                                        Some(tenant_id) => add_realm_user_identifier(tenant_id, context.realm_id, realm_user_id, input).await,
                                        None => add_standalone_realm_user_identifier(context.realm_id, realm_user_id, input).await,
                                    };
                                    match result {
                                        Ok(_) => { identifier_value.set(String::new()); detail.restart(); }
                                        Err(error) => identifier_error.set(Some(crate::state::safe_error_message(&error))),
                                    }
                                    adding_identifier.set(false);
                                });
                            }
                        },
                            Input { r#type: "email", placeholder: "additional email", value: identifier_value, oninput: move |event: FormEvent| identifier_value.set(event.value()) }
                            Button { variant: ButtonVariant::Secondary, r#type: "submit", disabled: adding_identifier(), "Add Identifier" }
                        }
                    }
                    if let Some(error) = identifier_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                }
            }
            ClientAccessPanel { context: context.clone(), realm_user_id: realm_user_id.clone() }
        },
    }
}

#[component]
fn LifecycleToggle(
    context: RealmContext,
    realm_user_id: String,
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
        "Disable User"
    } else {
        "Re-enable User"
    };
    rsx! {
        Button {
            variant: ButtonVariant::Secondary,
            disabled: working(),
            onclick: move |_| {
                working.set(true);
                let context = context.clone();
                let realm_user_id = realm_user_id.clone();
                let next_status = next_status.to_owned();
                spawn(async move {
                    let input = UpdateRealmUser { expected_revision: revision, display_name: None, status: Some(next_status) };
                    let _ = match context.tenant_id {
                        Some(tenant_id) => update_realm_user(tenant_id, context.realm_id, realm_user_id, input).await,
                        None => update_standalone_realm_user(context.realm_id, realm_user_id, input).await,
                    };
                    working.set(false);
                    on_updated.call(());
                });
            },
            "{label}"
        }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("users.rs");

    /// A Realm User's screen is a wholly separate directory from management Users
    /// (`admin-console-users` req "Present one human identity model") — this file must never
    /// reference management-plane shapes that would imply one is the other's profile.
    #[test]
    fn realm_user_screen_never_references_management_user_shapes() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        for management_shaped in ["TenantUserSummary", "membership_role", "joined_at"] {
            assert!(
                !implementation.contains(management_shaped),
                "Realm User screen must not reference management User shape: {management_shaped}"
            );
        }
    }

    /// An administrator can start recovery for a `claim_required` Realm User but can never set a
    /// credential directly — recovery is completed only by the Realm User themselves through the
    /// public link (`realm-user-directory` spec, "Require credential recovery for migrated Realm
    /// subjects").
    #[test]
    fn recovery_offers_no_admin_password_set_control() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        assert!(implementation.contains("Start credential recovery"));
        assert!(!implementation.contains("PasswordInput"));
        assert!(!implementation.contains("type: \"password\""));
    }
}
