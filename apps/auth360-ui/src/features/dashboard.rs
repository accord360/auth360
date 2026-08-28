//! The console home page (`/console`).
//!
//! Orients a signed-in administrator rather than acting as a link to another page: who they are
//! signed in as, which deployment they are administering, the Tenants their authority reaches,
//! and the console's real entry points.
//!
//! The Tenant summary here is **navigational only**. Choosing the active Tenant remains the
//! sidebar dropdown's job (see the `management-console-usability` spec, "Select the active Tenant
//! from one persistent control"), so nothing on this page invokes that server function.

use dioxus::prelude::*;
use dioxus_icons::lucide::{Boxes, KeyRound, ShieldCheck, Users};

use crate::{
    api::identity::{
        ConsoleDeployment, TenantMembership, console_deployment, console_identity, list_tenants,
    },
    components::compositions::{ErrorState, LoadingTable, StatusBadge},
    routes::Route,
};

/// Each resource fails independently. Only the deployment mode is load-bearing for the page's
/// shape; identity and the Tenant directory degrade in place, so one failing call leaves the page
/// navigable rather than replacing it with a dead end.
#[component]
pub fn ConsoleHomePage() -> Element {
    let deployment = use_server_future(console_deployment)?;
    let identity = use_server_future(console_identity)?;
    let tenants = use_server_future(list_tenants)?;

    let Some(deployment) = deployment() else {
        return rsx! { LoadingTable { rows: 4 } };
    };
    let deployment = match deployment {
        Ok(deployment) => deployment,
        // Without the mode there is no page to draw: managed and standalone are different screens.
        // `request_id` is `None` here for the same reason as every other console screen - the API's
        // `ControlErrorResponse.request_id` does not survive the server-fn error channel, which
        // stringifies. `ErrorState` renders one whenever it is available.
        Err(error) => {
            return rsx! {
                ErrorState { message: crate::state::safe_error_message(&error), request_id: None }
            };
        }
    };

    // Best-effort: a signed-out or failing identity call must not blank the page.
    let signed_in_as = match identity() {
        Some(Ok(identity)) => Some(
            identity
                .identifier
                .clone()
                .unwrap_or_else(|| identity.display_name.clone()),
        ),
        _ => None,
    };

    // Reduced to a display-safe message here so the error type never leaks into a component
    // prop. An unauthorized failure becomes `TenantsState::SignedOut` instead: there is no point
    // showing "administrator authentication required" as an error a visitor can only stare at.
    let tenants = match tenants() {
        None => TenantsState::Loading,
        Some(Ok(tenants)) => TenantsState::Loaded(tenants),
        Some(Err(error)) if crate::state::is_unauthorized(&error) => TenantsState::SignedOut,
        Some(Err(error)) => TenantsState::Failed(crate::state::safe_error_message(&error)),
    };

    rsx! { ConsoleHome { deployment, signed_in_as, tenants } }
}

/// The Tenant directory's own state, so one failing or unauthenticated call degrades in place
/// instead of replacing the whole console.
#[derive(Clone, PartialEq)]
enum TenantsState {
    Loading,
    SignedOut,
    Failed(String),
    Loaded(Vec<TenantMembership>),
}

#[component]
fn ConsoleHome(
    deployment: ConsoleDeployment,
    signed_in_as: Option<String>,
    tenants: TenantsState,
) -> Element {
    let standalone = deployment.mode == "standalone";

    rsx! {
        header { class: "console-hero",
            div {
                p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-widest uppercase",
                    if standalone { "Standalone deployment" } else { "Managed deployment" }
                }
                h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "Auth360 management" }
                p { class: "max-w-208 mt-[0.35rem] text-text-muted leading-[1.5]",
                    "You are signed in as a management User. That authority administers Tenants, Realms, and their configuration — it is not an application identity: Realm Users hold access to a Realm's OAuth Clients separately, and the two never mix."
                }
            }
            if let Some(signed_in_as) = signed_in_as {
                div { class: "tenant-directory-count",
                    strong { class: "text-[0.95rem] font-semibold", "{signed_in_as}" }
                    span { "Signed in" }
                }
            }
        }

        if standalone {
            StandaloneEntryPoints { realm_id: deployment.standalone_realm_id.clone().unwrap_or_default() }
        } else {
            match tenants {
                TenantsState::Loading => rsx! { LoadingTable { rows: 3 } },
                // The visitor has no session. Offer the one action that resolves it rather than
                // an error message they cannot act on.
                TenantsState::SignedOut => rsx! {
                    section { class: "empty-directory",
                        h2 { "Sign in to continue" }
                        p { class: "mt-[0.35rem] text-text-muted text-[0.85rem] leading-[1.55]",
                            "Your management session has ended, so this console cannot load your Tenants. Signing in again restores it."
                        }
                        div { class: "mt-[1.1rem]",
                            a { class: "landing-button landing-button-primary", href: "/auth/start?return_to=/console", "Sign in" }
                        }
                    }
                },
                // Scoped to this section: the hero and the rest of the console stay usable.
                TenantsState::Failed(message) => rsx! {
                    section { class: "directory-section",
                        div { class: "directory-section-heading", div { h2 { "Your Tenants" } } }
                        ErrorState { message, request_id: None }
                    }
                },
                TenantsState::Loaded(tenants) if tenants.is_empty() => rsx! {
                    section { class: "empty-directory",
                        h2 { "No Tenant memberships" }
                        p { class: "mt-[0.35rem] text-text-muted text-[0.85rem] leading-[1.55]",
                            "Your management User does not belong to a Tenant yet, so there is nothing to administer. A Tenant owner has to grant you access before this console can show anything."
                        }
                        div { class: "mt-[1.1rem]",
                            Link { class: "landing-button landing-button-secondary", to: Route::Tenants {}, "Review Tenant Directory" }
                        }
                    }
                },
                TenantsState::Loaded(tenants) => rsx! { ManagedEntryPoints { tenants } },
            }
        }
    }
}

/// Managed mode: the Tenants this administrator can reach, each linking straight into its
/// management surfaces. Purely navigational — the sidebar dropdown still owns Tenant selection.
#[component]
fn ManagedEntryPoints(tenants: Vec<TenantMembership>) -> Element {
    rsx! {
        section { class: "directory-section",
            div { class: "directory-section-heading",
                div {
                    h2 { "Your Tenants" }
                    p { "Each Tenant is a separate management and Realm boundary. Opening one does not change your active Tenant — the sidebar selector does that." }
                }
                span { class: "text-text-muted text-[0.72rem] leading-[1.4]",
                    if tenants.len() == 1 { "1 membership" } else { "{tenants.len()} memberships" }
                }
            }
            div { class: "tenant-card-grid",
                for tenant in tenants {
                    TenantEntryCard { key: "{tenant.tenant_id}", tenant }
                }
            }
        }
    }
}

#[component]
fn TenantEntryCard(tenant: TenantMembership) -> Element {
    let tenant_id = tenant.tenant_id.clone();
    rsx! {
        article { class: "tenant-card",
            div { class: "tenant-card-topline",
                span { class: "tenant-card-label", "Tenant" }
                if tenant.selected { StatusBadge { label: "Active".to_string(), tone: "success".to_string() } }
            }
            h2 { "{tenant.name}" }
            p { class: "tenant-card-slug mono", "{tenant.slug}" }
            div { class: "tenant-card-detail",
                span { "Your management role" }
                strong { "{tenant.membership_role}" }
            }
            div { class: "mt-[0.9rem] flex flex-wrap gap-[0.4rem]",
                Link {
                    class: "landing-button landing-button-secondary text-[0.78rem]",
                    to: Route::Tenant { tenant_id: tenant_id.clone() },
                    "Overview"
                }
                Link {
                    class: "landing-button landing-button-secondary text-[0.78rem]",
                    to: Route::TenantUsers { tenant_id: tenant_id.clone() },
                    "Users"
                }
                Link {
                    class: "landing-button landing-button-secondary text-[0.78rem]",
                    to: Route::TenantResourceSets { tenant_id },
                    "Resource Sets"
                }
            }
        }
    }
}

/// Standalone mode administers exactly one preconfigured Realm, so there is no Tenant selection
/// and no multi-Tenant summary to present.
#[component]
fn StandaloneEntryPoints(realm_id: String) -> Element {
    rsx! {
        section { class: "directory-section",
            div { class: "directory-section-heading",
                div {
                    h2 { "Your Realm" }
                    p { "This deployment administers one preconfigured Realm." }
                }
            }
            div { class: "tenant-card-grid",
                EntryCard {
                    label: "Realm Overview".to_string(),
                    description: "Protocol readiness, signing keys, and onboarding.".to_string(),
                    route: Route::StandaloneRealm { realm_id: realm_id.clone() },
                    icon: EntryIcon::Realm,
                }
                EntryCard {
                    label: "Realm Users".to_string(),
                    description: "The application identities that authenticate to this Realm's Clients.".to_string(),
                    route: Route::StandaloneRealmUsers { realm_id: realm_id.clone() },
                    icon: EntryIcon::Users,
                }
                EntryCard {
                    label: "Roles".to_string(),
                    description: "Realm-local authorization granted to Realm Users and Groups.".to_string(),
                    route: Route::StandaloneRealmRoles { realm_id: realm_id.clone() },
                    icon: EntryIcon::Roles,
                }
                EntryCard {
                    label: "OAuth Clients".to_string(),
                    description: "The applications that may request tokens from this Realm.".to_string(),
                    route: Route::StandaloneRealmClients { realm_id },
                    icon: EntryIcon::Clients,
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum EntryIcon {
    Realm,
    Users,
    Roles,
    Clients,
}

#[component]
fn EntryCard(label: String, description: String, route: Route, icon: EntryIcon) -> Element {
    rsx! {
        Link { class: "action-card", to: route,
            span { class: "text-accent-strong",
                match icon {
                    EntryIcon::Realm => rsx! { Boxes { size: "18px", stroke: "currentColor" } },
                    EntryIcon::Users => rsx! { Users { size: "18px", stroke: "currentColor" } },
                    EntryIcon::Roles => rsx! { ShieldCheck { size: "18px", stroke: "currentColor" } },
                    EntryIcon::Clients => rsx! { KeyRound { size: "18px", stroke: "currentColor" } },
                }
            }
            strong { class: "mt-[0.55rem] block text-[0.92rem]", "{label}" }
            span { class: "mt-[0.3rem] block text-text-muted text-[0.8rem] leading-[1.5]", "{description}" }
        }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("dashboard.rs");

    /// Only the implementation above the test module — otherwise these scans match the assertion
    /// literals in this very file.
    fn implementation() -> &'static str {
        SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("implementation precedes the test module")
    }

    /// The `management-console-usability` spec keeps active-Tenant selection in the sidebar
    /// dropdown alone. This page links to Tenants; it must never select one.
    #[test]
    fn console_home_navigates_without_selecting_a_tenant() {
        assert!(!implementation().contains("select_tenant"));
    }

    /// Standalone deployments have no Tenant plane to show.
    #[test]
    fn standalone_entry_points_reference_no_tenant_routes() {
        let standalone = implementation()
            .split("fn StandaloneEntryPoints")
            .nth(1)
            .and_then(|source| source.split("enum EntryIcon").next())
            .expect("standalone section exists");
        assert!(!standalone.contains("Route::Tenant"));
        assert!(!standalone.contains("list_tenants"));
    }

    /// Only the deployment mode may take the whole page down - it decides whether this is the
    /// managed or the standalone screen. Identity and the Tenant directory must degrade in place,
    /// or a signed-out visit (identity fails) or one slow directory replaces a navigable console
    /// with a dead end, contradicting the spec's "remains navigable".
    #[test]
    fn only_the_deployment_mode_can_fail_the_whole_page() {
        let page = implementation()
            .split("fn ConsoleHomePage")
            .nth(1)
            .and_then(|source| source.split("fn ConsoleHome(").next())
            .expect("the page component exists");
        // Exactly one full-page bail-out, and it is the deployment branch.
        assert_eq!(
            page.matches("return rsx!").count(),
            2,
            "expected one page-level loading return and one deployment-error return"
        );
        assert!(
            !page.contains("Some(Err(error)), _, _"),
            "resources must not be matched as a combined tuple; that fails the page on any one error"
        );
        // Identity is best-effort: its failure resolves to `None`, not an error page.
        assert!(page.contains("_ => None,"));

        // The Tenant directory carries its own three states inside the page body.
        let body = implementation()
            .split("fn ConsoleHome(")
            .nth(1)
            .expect("the body component exists");
        assert!(
            body.contains("TenantsState::Loading =>"),
            "tenant directory renders its own loading state"
        );
        assert!(
            body.contains("TenantsState::Failed(message)"),
            "tenant directory renders its own error state"
        );
        assert!(
            body.contains("TenantsState::SignedOut =>"),
            "an unauthenticated visitor is offered sign-in, not an error they cannot act on"
        );
    }

    /// Both async states are required by the spec's loading and failure scenarios.
    #[test]
    fn console_home_renders_shared_loading_and_error_states() {
        assert!(implementation().contains("LoadingTable"));
        assert!(implementation().contains("ErrorState"));
        assert!(implementation().contains("request_id:"));
    }
}
