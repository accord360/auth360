//! `/tenants/:tenant_id` — a Tenant's own overview: its Realms, and entry points into
//! management Users, Groups, and Resource Sets.

use dioxus::prelude::*;

use crate::{
    api::identity::{
        CreateTenantRealm, UpdateTenantRealm, create_tenant_realm, list_tenant_realms,
        tenant_context, update_tenant_realm,
    },
    components::{
        button::{Button, ButtonVariant},
        compositions::{ErrorState, LoadingTable, StatusBadge},
        dialog::{Dialog, DialogDescription, DialogTitle},
        input::Input,
        select::{Select, SelectOption},
    },
    form_values::slug_from_name,
    routes::Route,
};

#[component]
pub fn Tenant(tenant_id: String) -> Element {
    let context_id = tenant_id.clone();
    let realms_id = tenant_id.clone();
    let create_tenant_id = tenant_id.clone();
    let context = use_server_future(move || tenant_context(context_id.clone()))?;
    let mut realms = use_server_future(move || list_tenant_realms(realms_id.clone()))?;
    let mut realm_directory_epoch = use_context::<Signal<u32>>();
    let mut creating_realm = use_signal(|| false);
    let mut realm_name = use_signal(String::new);
    let mut realm_slug = use_signal(String::new);
    let mut slug_overridden = use_signal(|| false);
    let mut realm_error = use_signal(|| None::<String>);
    let mut editing_realm = use_signal(|| None::<String>);
    let mut edit_realm_name = use_signal(String::new);
    let mut edit_realm_status = use_signal(|| None::<String>);
    let mut edit_realm_error = use_signal(|| None::<String>);
    rsx! {
        match context() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(context)) => rsx! {
                header { class: "console-hero",
                    div {
                        p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-widest uppercase", "{crate::copy::TENANT_OVERVIEW}" }
                        h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "{context.name}" }
                        p { class: "max-w-208 mt-[0.35rem] text-text-muted leading-[1.5]", "Build and operate isolated identity Realms for this Tenant. Your current management role is {context.membership_role}." }
                    }
                }
                div { class: "metric-grid",
                    div { class: "metric", div { class: "metric-label", "Management members" } div { class: "metric-value", "{context.member_count}" } }
                    div { class: "metric", div { class: "metric-label", "Effective permissions" } div { class: "metric-value", "{context.permissions.len()}" } }
                    div { class: "metric", div { class: "metric-label", "Authorization revision" } div { class: "metric-value", "{context.authorization_revision}" } }
                }
                div { class: "page-actions",
                    Button { variant: ButtonVariant::Secondary, onclick: move |_| creating_realm.set(!creating_realm()), if creating_realm() { "Cancel" } else { "Create Realm" } }
                    Link { class: "button", to: Route::TenantUsers { tenant_id: tenant_id.clone() }, "Management Users" }
                    Link { class: "button", to: Route::TenantGroups { tenant_id: tenant_id.clone() }, "Management Groups" }
                }
                div { class: "action-grid",
                    button { class: "action-card", onclick: move |_| creating_realm.set(true), strong { "Create a Realm" } span { "Start a new isolated issuer and application identity boundary." } }
                    Link { class: "action-card", to: Route::TenantUsers { tenant_id: tenant_id.clone() }, strong { "Management Users" } span { "Directory of the global identities administering this Tenant." } }
                    Link { class: "action-card", to: Route::TenantGroups { tenant_id: tenant_id.clone() }, strong { "Management Groups" } span { "Organize management Users and their administration authority." } }
                    Link { class: "action-card", to: Route::TenantResourceSets { tenant_id: tenant_id.clone() }, strong { "{crate::copy::RESOURCE_SETS}" } span { "Named collections a management Role can be scoped to." } }
                }
                Dialog {
                    open: creating_realm(),
                    on_open_change: move |open| {
                        creating_realm.set(open);
                        if !open {
                            realm_error.set(None);
                        }
                    },
                    class: "realm-creation-dialog",
                    button {
                        class: "dialog-close",
                        r#type: "button",
                        aria_label: "Close Create Realm dialog",
                        onclick: move |_| creating_realm.set(false),
                        "×"
                    }
                    DialogTitle { "Create a Realm" }
                    DialogDescription {
                        "A Realm is an isolated issuer and application identity boundary. It is permanently owned by this Tenant."
                    }
                    div { class: "setup-progress", aria_label: "Realm setup",
                        span { class: "setup-step is-current", "1. Realm identity" }
                        span { class: "setup-step", "2. Configure Users & applications" }
                    }
                    form { class: "realm-creation-form", onsubmit: move |event| {
                        event.prevent_default();
                        realm_error.set(None);
                        let tenant_id = create_tenant_id.clone();
                        let input = CreateTenantRealm {
                            name: realm_name().trim().to_owned(),
                            slug: realm_slug().trim().to_owned(),
                        };
                        spawn(async move {
                            match create_tenant_realm(tenant_id, input).await {
                                Ok(_) => {
                                    realm_name.set(String::new());
                                    realm_slug.set(String::new());
                                    slug_overridden.set(false);
                                    creating_realm.set(false);
                                    realms.restart();
                                    realm_directory_epoch.with_mut(|epoch| *epoch += 1);
                                }
                                Err(error) => realm_error.set(Some(crate::state::safe_error_message(&error))),
                            }
                        });
                    },
                        section { class: "setup-section",
                            h3 { "Realm identity" }
                            p { "Choose a clear name and stable identifier for this isolation boundary." }
                            div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                                label { class: "grid content-start gap-[0.38rem]",
                                    span { "Realm name" }
                                    Input { required: true, maxlength: 200, placeholder: "Customer production", value: realm_name, oninput: move |event: FormEvent| {
                                        let value = event.value();
                                        let suggested_slug = slug_from_name(&value);
                                        realm_name.set(value);
                                        if !slug_overridden() {
                                            realm_slug.set(suggested_slug.clone());
                                        }
                                    } }
                                    small { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Shown throughout the management console." }
                                }
                                label { class: "grid content-start gap-[0.38rem]",
                                    span { "Realm slug" }
                                    Input { class: "font-mono", required: true, maxlength: 100, placeholder: "customer-production", value: realm_slug, oninput: move |event: FormEvent| {
                                        let value = event.value();
                                        if value.trim().is_empty() {
                                            let suggested_slug = slug_from_name(&realm_name());
                                            slug_overridden.set(false);
                                            realm_slug.set(suggested_slug.clone());
                                        } else {
                                            slug_overridden.set(true);
                                            realm_slug.set(value.clone());
                                        }
                                    } }
                                    small { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Generated from the name. Edit it if you need a different route identifier." }
                                }
                            }
                        }
                        section { class: "setup-section",
                            h3 { "Public issuer" }
                            p { "Auth360 derives the OAuth issuer from this deployment's public protocol address and the Realm slug. Configure the protocol address in deployment settings; do not use the console URL unless it proxies OAuth traffic to the API." }
                        }
                        if let Some(error) = realm_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                        div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border",
                            Button { variant: ButtonVariant::Secondary, r#type: "button", onclick: move |_| creating_realm.set(false), "Cancel" }
                            Button { r#type: "submit", "Create Realm" }
                        }
                    }
                }
                section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Realms" } }
                    match realms() {
                        None => rsx! { LoadingTable { rows: 3 } },
                        Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                        Some(Ok(items)) if items.is_empty() => rsx! { p { class: "p-[1.1rem]", "No Realms are owned by this Tenant." } },
                        Some(Ok(items)) => rsx! { div { class: "realm-card-grid", for realm in items {
                            article { class: "realm-card", key: "{realm.id}",
                                div { class: "realm-card-head",
                                    Link { class: "text-accent-strong font-bold no-underline hover:underline", to: Route::TenantRealm { tenant_id: tenant_id.clone(), realm_id: realm.id.clone() }, h3 { "{realm.name}" } }
                                    StatusBadge { label: realm.status.clone(), tone: if realm.status == "active" { "success".to_string() } else { "warning".to_string() } }
                                }
                                p { class: "font-mono text-[0.76rem]", "{realm.issuer}" }
                                div { class: "realm-card-meta", span { class: "text-text-muted text-[0.72rem] leading-[1.4]", "{realm.slug}" } Link { class: "text-accent-strong font-bold no-underline hover:underline", to: Route::TenantRealm { tenant_id: tenant_id.clone(), realm_id: realm.id.clone() }, "Open Realm →" } }
                                Button { variant: ButtonVariant::Secondary, onclick: {
                                    let realm_id = realm.id.clone();
                                    let current_name = realm.name.clone();
                                    let current_status = realm.status.clone();
                                    move |_| {
                                        if editing_realm().as_deref() == Some(realm_id.as_str()) {
                                            editing_realm.set(None);
                                        } else {
                                            edit_realm_error.set(None);
                                            edit_realm_name.set(current_name.clone());
                                            edit_realm_status.set(Some(current_status.clone()));
                                            editing_realm.set(Some(realm_id.clone()));
                                        }
                                    }
                                }, if editing_realm().as_deref() == Some(realm.id.as_str()) { "Cancel Edit" } else { "Edit Realm" } }
                                if editing_realm().as_deref() == Some(realm.id.as_str()) {
                                    form { class: "grid grid-cols-1 sm:grid-cols-2 gap-4", onsubmit: {
                                        let tenant_id = tenant_id.clone();
                                        let realm_id = realm.id.clone();
                                        let expected_config_revision = realm.config_revision;
                                        move |event: FormEvent| {
                                            event.prevent_default();
                                            edit_realm_error.set(None);
                                            let tenant_id = tenant_id.clone();
                                            let realm_id = realm_id.clone();
                                            let input = UpdateTenantRealm { expected_config_revision, name: Some(edit_realm_name().trim().to_owned()), status: edit_realm_status() };
                                            spawn(async move {
                                                match update_tenant_realm(tenant_id, realm_id, input).await {
                                                    Ok(_) => { editing_realm.set(None); realms.restart(); }
                                                    Err(error) => edit_realm_error.set(Some(crate::state::safe_error_message(&error))),
                                                }
                                            });
                                        }
                                    },
                                        label { class: "grid content-start gap-[0.38rem]", span { "Realm Name" } Input { required: true, value: edit_realm_name, oninput: move |event: FormEvent| edit_realm_name.set(event.value()) } }
                                        label { class: "grid content-start gap-[0.38rem]", span { "Lifecycle" }
                                            Select::<String> {
                                                value: ReadSignal::new(edit_realm_status),
                                                aria_label: "Lifecycle",
                                                on_value_change: move |value: Option<String>| edit_realm_status.set(value),
                                                SelectOption::<String> { index: 0usize, value: "active".to_string(), text_value: "Active".to_string(), "Active" }
                                                SelectOption::<String> { index: 1usize, value: "disabled".to_string(), text_value: "Disabled".to_string(), "Disabled" }
                                            }
                                        }
                                        div { class: "col-span-full flex justify-end", Button { r#type: "submit", "Save Realm" } }
                                    }
                                    if let Some(error) = edit_realm_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                                }
                            }
                        } } },
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("index.rs");

    fn implementation() -> &'static str {
        SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("implementation precedes the test module")
    }

    #[test]
    fn tenant_overview_never_offers_tenant_switching_controls() {
        assert!(!implementation().contains("Select Tenant"));
        assert!(!implementation().contains("Switch Tenant"));
    }

    #[test]
    fn realm_creation_keeps_generated_identifiers_editable() {
        assert!(implementation().contains("slug_from_name"));
        assert!(implementation().contains("slug_overridden"));
        assert!(implementation().contains("public protocol address"));
    }

    #[test]
    fn managed_realms_are_updated_with_their_current_config_revision() {
        assert!(implementation().contains("UpdateTenantRealm"));
        assert!(implementation().contains("expected_config_revision"));
        assert!(implementation().contains("Save Realm"));
        assert!(implementation().contains("safe_error_message"));
    }

    /// Sibling of `identity_console.rs`'s
    /// `creating_a_realm_invalidates_the_shared_realm_directory_signal_the_sidebar_reads`: that
    /// test verifies the sidebar's `TenantRealmNavigation` reads the shared epoch signal before
    /// fetching; this half verifies this page bumps it, and only after the local `realms.restart()`
    /// in the same success branch — bumping first would refresh the sidebar against stale data.
    #[test]
    fn realm_creation_bumps_the_shared_realm_directory_signal_after_restart() {
        let page = implementation();
        assert!(page.contains("use_context::<Signal<u32>>()"));
        let restart = page.find("realms.restart()").unwrap();
        let epoch_bump = page
            .find("realm_directory_epoch.with_mut(|epoch| *epoch += 1)")
            .unwrap();
        assert!(restart < epoch_bump);
    }
}
