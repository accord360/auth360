//! `/tenants` — the Tenant directory a management User can select from.

use dioxus::prelude::*;

use crate::{
    api::identity::{list_tenants, select_tenant},
    components::compositions::{ErrorState, LoadingTable, StatusBadge},
    routes::Route,
};

#[component]
pub fn Tenants() -> Element {
    let tenants = use_server_future(list_tenants)?;
    rsx! {
        match tenants() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(items)) => rsx! {
                header { class: "console-hero tenant-directory-hero",
                    div {
                        p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-widest uppercase", "Management console" }
                        h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "Tenant Directory" }
                        p { class: "max-w-208 mt-[0.35rem] text-text-muted leading-[1.5]", "Choose the Tenant boundary you want to administer. Changing it clears prior Realm context and reloads your server-derived authority." }
                    }
                    div { class: "tenant-directory-count",
                        strong { "{items.len()}" }
                        span { if items.len() == 1 { "Tenant membership" } else { "Tenant memberships" } }
                    }
                }
                if items.is_empty() {
                    section { class: "empty-directory",
                        h2 { "No Tenant memberships" }
                        p { "You do not currently belong to a Tenant. Ask a Tenant owner to grant management access." }
                    }
                } else {
                    section { class: "directory-section",
                        div { class: "directory-section-heading",
                            div { h2 { "Your Tenants" } p { "Each card is a separate management and Realm boundary." } }
                            span { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Select one to continue" }
                        }
                        div { class: "tenant-card-grid",
                            for tenant in items {
                                TenantCard { key: "{tenant.tenant_id}", tenant }
                            }
                        }
                    }
                }
            },
        }
    }
}

#[component]
fn TenantCard(tenant: crate::api::identity::TenantMembership) -> Element {
    let tenant_id = tenant.tenant_id.clone();
    let action_label = if tenant.selected {
        "Open Tenant"
    } else {
        "Select Tenant"
    };
    rsx! {
        article { class: if tenant.selected { "tenant-card is-selected" } else { "tenant-card" },
            div { class: "tenant-card-topline",
                span { class: "tenant-card-label", "Tenant" }
                if tenant.selected { StatusBadge { label: "Selected".to_string(), tone: "success".to_string() } }
            }
            h2 { "{tenant.name}" }
            p { class: "tenant-card-slug mono", "{tenant.slug}" }
            div { class: "tenant-card-detail",
                span { "Management role" }
                strong { "{tenant.membership_role}" }
            }
            if tenant.selected {
                Link { class: "button button-primary", to: Route::Tenant { tenant_id }, "{action_label}" }
            } else {
                TenantSelectionLink { tenant: tenant.clone(), label: Some(action_label.to_string()) }
            }
        }
    }
}

/// Tenant selection is an explicit server mutation. The client never carries a selected-Tenant
/// signal across a navigation; once selection succeeds it enters a route rooted at the new
/// Tenant, which drops every old Tenant/Realm server future with the previous route tree.
#[component]
fn TenantSelectionLink(
    tenant: crate::api::identity::TenantMembership,
    #[props(default)] active: bool,
    #[props(default)] label: Option<String>,
) -> Element {
    let navigator = use_navigator();
    let mut selecting = use_signal(|| false);
    let tenant_id = tenant.tenant_id.clone();
    let is_action = label.is_some();
    rsx! {
        button {
            class: if is_action { "button button-primary" } else if active { "nav-link is-active" } else { "nav-link" },
            aria_current: if active { "page" } else { "false" },
            disabled: selecting(),
            onclick: move |_| {
                let tenant_id = tenant_id.clone();
                selecting.set(true);
                spawn(async move {
                    if select_tenant(tenant_id.clone()).await.is_ok() {
                        navigator.push(Route::Tenant { tenant_id });
                    }
                    selecting.set(false);
                });
            },
            if selecting() { "Selecting…" } else if let Some(label) = label { "{label}" } else { "{tenant.name}" }
        }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("index.rs");

    #[test]
    fn tenant_switching_selects_server_context_before_entering_the_tenant_route() {
        let selector = SOURCE
            .split("fn TenantSelectionLink")
            .nth(1)
            .and_then(|source| source.split("#[cfg(test)]").next())
            .expect("Tenant selection control exists");
        let select = selector
            .find("select_tenant(tenant_id.clone()).await")
            .expect("selection is API-backed");
        let navigation = selector
            .find("navigator.push(Route::Tenant { tenant_id })")
            .expect("selection enters a Tenant-rooted route");
        assert!(select < navigation);
    }

    #[test]
    fn selecting_a_tenant_enters_a_new_route_tree_instead_of_reusing_prior_context() {
        let selector = SOURCE
            .split("fn TenantSelectionLink")
            .nth(1)
            .and_then(|source| source.split("#[cfg(test)]").next())
            .expect("Tenant selection control exists");
        assert!(selector.contains("navigator.push(Route::Tenant { tenant_id })"));
        assert!(!selector.contains("use_context_provider"));
    }
}
