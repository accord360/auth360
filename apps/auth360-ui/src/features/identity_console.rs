//! Management/Tenant shell and Tenant-scoped screens.
//!
//! A Tenant is selected only through the API-backed server function. Every Realm child route
//! includes both its Tenant and Realm, so switching either boundary tears down the prior page's
//! server futures instead of allowing data or a pending mutation to bleed across customers.
//!
//! Realm administration screens live in [`crate::features::realm`] as self-contained feature
//! modules that receive a resolved [`crate::features::realm::RealmContext`] rather than reaching
//! into Tenant-specific state, so the same modules mount here (inside the managed shell) and
//! directly under [`StandaloneShell`].

use dioxus::prelude::*;

use crate::{
    api::identity::{
        CreateTenantRealm, UpdateTenantRealm, console_deployment, create_tenant_realm,
        list_tenant_realms, list_tenants, select_tenant, tenant_context, update_tenant_realm,
    },
    components::{
        compositions::{
            BreadcrumbSegment, ConsoleBreadcrumb, ErrorState, LoadingTable, ProductMark,
            StatusBadge,
        },
        dialog::{Dialog, DialogDescription, DialogTitle},
    },
    features::realm::RealmSection,
    form_values::{issuer_from_origin, slug_from_name},
    routes::Route,
};

#[component]
pub fn IdentityShell() -> Element {
    let deployment = use_server_future(console_deployment)?;
    rsx! {
        match deployment() {
            None => rsx! { main { class: "content", LoadingTable { rows: 4 } } },
            Some(Err(error)) => rsx! { main { class: "content", ErrorState { message: crate::state::safe_error_message(&error), request_id: None } } },
            Some(Ok(deployment)) if deployment.mode == "standalone" => rsx! {
                StandaloneShell { realm_id: deployment.standalone_realm_id.unwrap_or_default() }
            },
            Some(Ok(_)) => rsx! { ManagementShell {} },
        }
    }
}

#[component]
fn ManagementShell() -> Element {
    let tenants = use_server_future(list_tenants)?;
    let route = use_route::<Route>();
    let active_tenant_id = route_tenant_id(&route).map(str::to_owned);
    let breadcrumbs = managed_breadcrumbs(&route);
    rsx! {
        div { class: "app-shell",
            aside { class: "app-sidebar",
                div { class: "brand", ProductMark {}, span { "Auth360" } }
                div { class: "sidebar-tenant-picker",
                    match tenants() {
                        None => rsx! { select { class: "select-input tenant-picker", disabled: true, option { "Loading Tenants…" } } },
                        Some(Err(_)) => rsx! { span { class: "field-help", role: "status", "Tenant selector unavailable." } },
                        Some(Ok(items)) => rsx! { TenantPicker { tenants: items, active_tenant_id: active_tenant_id.clone() } },
                    }
                }
                if let Some(tenant_id) = active_tenant_id.clone() {
                    TenantManagementNavigation { tenant_id: tenant_id.clone() }
                    TenantRealmNavigation { tenant_id }
                }
            }
            main { class: "app-main",
                header { class: "topbar",
                    ConsoleBreadcrumb { segments: breadcrumbs }
                    a { class: "nav-link", href: "/logout", "Sign Out" }
                }
                div { class: "content", Outlet::<Route> {} }
            }
        }
    }
}

fn breadcrumb(label: &str, destination: Option<Route>) -> BreadcrumbSegment {
    BreadcrumbSegment {
        label: label.to_owned(),
        destination,
    }
}

fn managed_breadcrumbs(route: &Route) -> Vec<BreadcrumbSegment> {
    let auth360 = || breadcrumb("Auth360", Some(Route::Console {}));
    let management = |tenant_id: &str| {
        breadcrumb(
            "Management",
            Some(Route::Tenant {
                tenant_id: tenant_id.to_owned(),
            }),
        )
    };
    match route {
        Route::Tenant { .. } => vec![auth360(), breadcrumb("Management", None)],
        Route::TenantUsers { tenant_id } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb("Management Users", None),
        ],
        Route::TenantUser { tenant_id, .. } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb(
                "Management Users",
                Some(Route::TenantUsers {
                    tenant_id: tenant_id.clone(),
                }),
            ),
            breadcrumb("User Details", None),
        ],
        Route::TenantGroups { tenant_id } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb("Management Groups", None),
        ],
        Route::TenantGroup { tenant_id, .. } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb(
                "Management Groups",
                Some(Route::TenantGroups {
                    tenant_id: tenant_id.clone(),
                }),
            ),
            breadcrumb("Group Details", None),
        ],
        Route::TenantResourceSets { tenant_id } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb("Resource Sets", None),
        ],
        Route::TenantRealm { tenant_id, .. } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb("Realm Overview", None),
        ],
        Route::TenantRealmUsers {
            tenant_id,
            realm_id,
        } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb(
                "Realm Overview",
                Some(Route::TenantRealm {
                    tenant_id: tenant_id.clone(),
                    realm_id: realm_id.clone(),
                }),
            ),
            breadcrumb("Realm Users", None),
        ],
        Route::TenantRealmUser {
            tenant_id,
            realm_id,
            ..
        } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb(
                "Realm Overview",
                Some(Route::TenantRealm {
                    tenant_id: tenant_id.clone(),
                    realm_id: realm_id.clone(),
                }),
            ),
            breadcrumb(
                "Realm Users",
                Some(Route::TenantRealmUsers {
                    tenant_id: tenant_id.clone(),
                    realm_id: realm_id.clone(),
                }),
            ),
            breadcrumb("User Details", None),
        ],
        Route::TenantRealmGroups {
            tenant_id,
            realm_id,
        } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb(
                "Realm Overview",
                Some(Route::TenantRealm {
                    tenant_id: tenant_id.clone(),
                    realm_id: realm_id.clone(),
                }),
            ),
            breadcrumb("Realm Groups", None),
        ],
        Route::TenantRealmGroup {
            tenant_id,
            realm_id,
            ..
        } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb(
                "Realm Overview",
                Some(Route::TenantRealm {
                    tenant_id: tenant_id.clone(),
                    realm_id: realm_id.clone(),
                }),
            ),
            breadcrumb(
                "Realm Groups",
                Some(Route::TenantRealmGroups {
                    tenant_id: tenant_id.clone(),
                    realm_id: realm_id.clone(),
                }),
            ),
            breadcrumb("Group Details", None),
        ],
        Route::TenantRealmRoles {
            tenant_id,
            realm_id,
        } => vec![
            auth360(),
            management(tenant_id),
            breadcrumb(
                "Realm Overview",
                Some(Route::TenantRealm {
                    tenant_id: tenant_id.clone(),
                    realm_id: realm_id.clone(),
                }),
            ),
            breadcrumb("Realm Roles", None),
        ],
        Route::Tenants { .. } => vec![auth360(), breadcrumb("Tenants", None)],
        _ => vec![breadcrumb("Auth360", None)],
    }
}

/// The sole Tenant selector in the managed console. It commits selection to the API before
/// entering the next route, keeping the active boundary server-owned and stale futures scoped.
#[component]
fn TenantPicker(
    tenants: Vec<crate::api::identity::TenantMembership>,
    active_tenant_id: Option<String>,
) -> Element {
    let navigator = use_navigator();
    let mut selecting = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let selected = active_tenant_id.unwrap_or_default();
    rsx! {
        label { class: "tenant-picker-label",
            span { class: "sr-only", "Selected Tenant" }
            select {
                class: "select-input tenant-picker",
                value: selected,
                disabled: selecting(),
                onchange: move |event| {
                    let tenant_id = event.value();
                    if tenant_id.is_empty() { return; }
                    selecting.set(true);
                    error.set(None);
                    spawn(async move {
                        match select_tenant(tenant_id.clone()).await {
                            Ok(_) => {
                                navigator.push(Route::Tenant { tenant_id });
                            }
                            Err(request_error) => {
                                error.set(Some(crate::state::safe_error_message(&request_error)));
                            }
                        }
                        selecting.set(false);
                    });
                },
                option { value: "", disabled: true, "Select Tenant" }
                for tenant in tenants {
                    option { key: "{tenant.tenant_id}", value: "{tenant.tenant_id}", "{tenant.name}" }
                }
            }
        }
        if selecting() { span { class: "field-help", role: "status", "Switching Tenant…" } }
        if let Some(error) = error() { span { class: "field-error", role: "alert", "{error}" } }
    }
}

/// Links to the current Tenant's own directories — separate from Realm navigation, since a
/// management User and a Realm User are never the same identity.
#[component]
fn TenantManagementNavigation(tenant_id: String) -> Element {
    let route = use_route::<Route>();
    let is_users = matches!(route, Route::TenantUser { .. } | Route::TenantUsers { .. });
    let is_groups = matches!(
        route,
        Route::TenantGroup { .. } | Route::TenantGroups { .. }
    );
    let is_resource_sets = matches!(route, Route::TenantResourceSets { .. });
    rsx! {
        nav { class: "tenant-nav-context", aria_label: "Tenant management",
            p { class: "nav-group-title", "Management" }
            ul { class: "nav-list",
                li { Link { class: if is_users { "nav-link is-active" } else { "nav-link" }, to: Route::TenantUsers { tenant_id: tenant_id.clone() }, "Management Users" } }
                li { Link { class: if is_groups { "nav-link is-active" } else { "nav-link" }, to: Route::TenantGroups { tenant_id: tenant_id.clone() }, "Management Groups" } }
                li { Link { class: if is_resource_sets { "nav-link is-active" } else { "nav-link" }, to: Route::TenantResourceSets { tenant_id }, "{crate::copy::RESOURCE_SETS}" } }
            }
        }
    }
}

/// The Tenant is the first navigation boundary. Realm navigation is intentionally mounted only
/// after a Tenant route has been entered, so a user cannot mistake a Realm from one Tenant for
/// one belonging to another.
#[component]
fn TenantRealmNavigation(tenant_id: String) -> Element {
    let realm_tenant_id = tenant_id.clone();
    let realms = use_server_future(move || list_tenant_realms(realm_tenant_id.clone()))?;
    let route = use_route::<Route>();
    let active_realm_id = route_realm_id(&route).map(str::to_owned);
    let active_section = route_realm_section(&route);
    rsx! {
        nav { class: "tenant-nav-context", aria_label: "Current Tenant Realm navigation",
            div { class: "tenant-nav-heading",
                p { class: "nav-group-title", "Current Tenant" }
                Link { class: "tenant-overview-link", to: Route::Tenant { tenant_id: tenant_id.clone() }, "Tenant Overview" }
            }
            p { class: "nav-group-title", "Realms" }
            match realms() {
                None => rsx! { p { class: "field-help nav-empty", "Loading Realms…" } },
                Some(Err(_)) => rsx! { p { class: "field-help nav-empty", "Realm navigation is unavailable." } },
                Some(Ok(items)) if items.is_empty() => rsx! {
                    div { class: "nav-empty",
                        p { "No Realms yet." }
                        Link { class: "entity-link", to: Route::Tenant { tenant_id: tenant_id.clone() }, "Create a Realm" }
                    }
                },
                Some(Ok(items)) => rsx! { ul { class: "nav-list realm-nav-list",
                    for realm in items {
                        li { key: "{realm.id}",
                            Link {
                                class: if active_realm_id.as_deref() == Some(realm.id.as_str()) { "nav-link realm-nav-link is-active" } else { "nav-link realm-nav-link" },
                                to: Route::TenantRealm { tenant_id: tenant_id.clone(), realm_id: realm.id.clone() },
                                span { class: "realm-nav-name", "{realm.name}" }
                                span { class: "realm-nav-slug", "{realm.slug}" }
                            }
                            if active_realm_id.as_deref() == Some(realm.id.as_str()) {
                                RealmNavigationItems { tenant_id: tenant_id.clone(), realm_id: realm.id, active_section }
                            }
                        }
                    }
                } },
            }
            Link { class: "nav-link realm-create-link", to: Route::Tenant { tenant_id }, "+ Create Realm" }
        }
    }
}

#[component]
fn RealmNavigationItems(
    tenant_id: String,
    realm_id: String,
    active_section: RealmSection,
) -> Element {
    let overview_tenant = tenant_id.clone();
    let overview_realm = realm_id.clone();
    let users_tenant = tenant_id.clone();
    let users_realm = realm_id.clone();
    let groups_tenant = tenant_id.clone();
    let groups_realm = realm_id.clone();
    rsx! {
        ul { class: "realm-subnav", aria_label: "Realm administration",
            li { Link { class: if active_section == RealmSection::Overview { "realm-subnav-link is-active" } else { "realm-subnav-link" }, to: Route::TenantRealm { tenant_id: overview_tenant, realm_id: overview_realm }, "Overview" } }
            li { Link { class: if active_section == RealmSection::Users { "realm-subnav-link is-active" } else { "realm-subnav-link" }, to: Route::TenantRealmUsers { tenant_id: users_tenant, realm_id: users_realm }, "Users" } }
            li { Link { class: if active_section == RealmSection::Groups { "realm-subnav-link is-active" } else { "realm-subnav-link" }, to: Route::TenantRealmGroups { tenant_id: groups_tenant, realm_id: groups_realm }, "Groups" } }
            li { Link { class: if active_section == RealmSection::Roles { "realm-subnav-link is-active" } else { "realm-subnav-link" }, to: Route::TenantRealmRoles { tenant_id, realm_id }, "Roles" } }
        }
    }
}

fn route_tenant_id(route: &Route) -> Option<&str> {
    match route {
        Route::Tenant { tenant_id }
        | Route::TenantGroups { tenant_id }
        | Route::TenantGroup { tenant_id, .. }
        | Route::TenantUsers { tenant_id }
        | Route::TenantUser { tenant_id, .. }
        | Route::TenantResourceSets { tenant_id }
        | Route::TenantRealm { tenant_id, .. }
        | Route::TenantRealmUsers { tenant_id, .. }
        | Route::TenantRealmUser { tenant_id, .. }
        | Route::TenantRealmGroups { tenant_id, .. }
        | Route::TenantRealmGroup { tenant_id, .. }
        | Route::TenantRealmRoles { tenant_id, .. } => Some(tenant_id),
        _ => None,
    }
}

fn route_realm_id(route: &Route) -> Option<&str> {
    match route {
        Route::TenantRealm { realm_id, .. }
        | Route::TenantRealmUsers { realm_id, .. }
        | Route::TenantRealmUser { realm_id, .. }
        | Route::TenantRealmGroups { realm_id, .. }
        | Route::TenantRealmGroup { realm_id, .. }
        | Route::TenantRealmRoles { realm_id, .. }
        | Route::StandaloneRealm { realm_id }
        | Route::StandaloneRealmUser { realm_id, .. }
        | Route::StandaloneRealmGroup { realm_id, .. }
        | Route::StandaloneRealmRoles { realm_id } => Some(realm_id),
        _ => None,
    }
}

fn route_realm_section(route: &Route) -> RealmSection {
    match route {
        Route::TenantRealmUsers { .. }
        | Route::TenantRealmUser { .. }
        | Route::StandaloneRealmUser { .. } => RealmSection::Users,
        Route::TenantRealmGroups { .. }
        | Route::TenantRealmGroup { .. }
        | Route::StandaloneRealmGroup { .. } => RealmSection::Groups,
        Route::TenantRealmRoles { .. } | Route::StandaloneRealmRoles { .. } => RealmSection::Roles,
        _ => RealmSection::Overview,
    }
}

#[component]
fn StandaloneShell(realm_id: String) -> Element {
    let route = use_route::<Route>();
    let active_section = route_realm_section(&route);
    rsx! {
        div { class: "app-shell",
            aside { class: "app-sidebar",
                div { class: "brand", ProductMark {}, span { "Auth360" } }
                p { class: "nav-group-title", "Standalone Realm" }
                ul { class: "realm-subnav", aria_label: "Realm administration",
                    li { Link { class: if active_section == RealmSection::Overview { "nav-link is-active" } else { "nav-link" }, to: Route::StandaloneRealm { realm_id: realm_id.clone() }, "Users & Groups" } }
                    li { Link { class: if active_section == RealmSection::Roles { "nav-link is-active" } else { "nav-link" }, to: Route::StandaloneRealmRoles { realm_id: realm_id.clone() }, "Roles" } }
                }
            }
            main { class: "app-main",
                header { class: "topbar",
                    div { class: "topbar-actions", span { class: "breadcrumb", "Auth360 / standalone Realm" } }
                    a { class: "nav-link", href: "/logout", "{crate::copy::SIGN_OUT}" }
                }
                div { class: "content", Outlet::<Route> {} }
            }
        }
    }
}

#[component]
pub fn TenantsPage() -> Element {
    let tenants = use_server_future(list_tenants)?;
    rsx! {
        match tenants() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(items)) => rsx! {
                header { class: "console-hero tenant-directory-hero",
                    div {
                        p { class: "console-eyebrow", "Management console" }
                        h1 { class: "page-title", "Tenant Directory" }
                        p { class: "page-description", "Choose the Tenant boundary you want to administer. Changing it clears prior Realm context and reloads your server-derived authority." }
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
                            span { class: "field-help", "Select one to continue" }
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

#[component]
pub fn TenantPage(tenant_id: String) -> Element {
    let context_id = tenant_id.clone();
    let realms_id = tenant_id.clone();
    let create_tenant_id = tenant_id.clone();
    let context = use_server_future(move || tenant_context(context_id.clone()))?;
    let mut realms = use_server_future(move || list_tenant_realms(realms_id.clone()))?;
    let mut creating_realm = use_signal(|| false);
    let mut realm_name = use_signal(String::new);
    let mut realm_slug = use_signal(String::new);
    let mut realm_issuer = use_signal(String::new);
    let mut slug_overridden = use_signal(|| false);
    let mut issuer_overridden = use_signal(|| false);
    let mut console_origin = use_signal(String::new);
    let mut realm_error = use_signal(|| None::<String>);
    let mut editing_realm = use_signal(|| None::<String>);
    let mut edit_realm_name = use_signal(String::new);
    let mut edit_realm_status = use_signal(String::new);
    let mut edit_realm_error = use_signal(|| None::<String>);
    use_effect(move || {
        spawn(async move {
            let evaluator = document::eval("return window.location.origin;");
            if let Ok(origin) = evaluator.join::<String>().await {
                console_origin.set(origin);
            }
        });
    });
    rsx! {
        match context() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(context)) => rsx! {
                header { class: "console-hero",
                    div {
                        p { class: "console-eyebrow", "{crate::copy::TENANT_OVERVIEW}" }
                        h1 { class: "page-title", "{context.name}" }
                        p { class: "page-description", "Build and operate isolated identity Realms for this Tenant. Your current management role is {context.membership_role}." }
                    }
                }
                div { class: "metric-grid",
                    div { class: "metric", div { class: "metric-label", "Management members" } div { class: "metric-value", "{context.member_count}" } }
                    div { class: "metric", div { class: "metric-label", "Effective permissions" } div { class: "metric-value", "{context.permissions.len()}" } }
                    div { class: "metric", div { class: "metric-label", "Authorization revision" } div { class: "metric-value", "{context.authorization_revision}" } }
                }
                div { class: "page-actions",
                    button { class: "button", onclick: move |_| creating_realm.set(!creating_realm()), if creating_realm() { "Cancel" } else { "Create Realm" } }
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
                            issuer: realm_issuer().trim().to_owned(),
                        };
                        spawn(async move {
                            match create_tenant_realm(tenant_id, input).await {
                                Ok(_) => {
                                    realm_name.set(String::new());
                                    realm_slug.set(String::new());
                                    realm_issuer.set(String::new());
                                    slug_overridden.set(false);
                                    issuer_overridden.set(false);
                                    creating_realm.set(false);
                                    realms.restart();
                                }
                                Err(error) => realm_error.set(Some(crate::state::safe_error_message(&error))),
                            }
                        });
                    },
                        section { class: "setup-section",
                            h3 { "Realm identity" }
                            p { "Choose a clear name and stable identifier for this isolation boundary." }
                            div { class: "form-grid",
                                label { class: "field",
                                    span { "Realm name" }
                                    input { class: "text-input", required: true, maxlength: 200, placeholder: "Customer production", value: realm_name, oninput: move |event| {
                                        let value = event.value();
                                        let suggested_slug = slug_from_name(&value);
                                        realm_name.set(value);
                                        if !slug_overridden() {
                                            realm_slug.set(suggested_slug.clone());
                                            if !issuer_overridden() {
                                                realm_issuer.set(issuer_from_origin(&console_origin(), &suggested_slug));
                                            }
                                        }
                                    } }
                                    small { class: "field-help", "Shown throughout the management console." }
                                }
                                label { class: "field",
                                    span { "Realm slug" }
                                    input { class: "text-input mono", required: true, maxlength: 100, placeholder: "customer-production", value: realm_slug, oninput: move |event| {
                                        let value = event.value();
                                        if value.trim().is_empty() {
                                            let suggested_slug = slug_from_name(&realm_name());
                                            slug_overridden.set(false);
                                            realm_slug.set(suggested_slug.clone());
                                            if !issuer_overridden() {
                                                realm_issuer.set(issuer_from_origin(&console_origin(), &suggested_slug));
                                            }
                                        } else {
                                            slug_overridden.set(true);
                                            realm_slug.set(value.clone());
                                            if !issuer_overridden() {
                                                realm_issuer.set(issuer_from_origin(&console_origin(), &value));
                                            }
                                        }
                                    } }
                                    small { class: "field-help", "Generated from the name. Edit it if you need a different route identifier." }
                                }
                            }
                        }
                        section { class: "setup-section",
                            h3 { "Issuer URL" }
                            p { "The issuer is the stable public identity endpoint for tokens issued by this Realm." }
                            label { class: "field",
                                    span { "Issuer" }
                                    input { class: "text-input mono", r#type: "url", required: true, maxlength: 2048, placeholder: "https://console.example/realms/customer-production", value: realm_issuer, oninput: move |event| {
                                        let value = event.value();
                                        if value.trim().is_empty() {
                                            issuer_overridden.set(false);
                                            realm_issuer.set(issuer_from_origin(&console_origin(), &realm_slug()));
                                        } else {
                                            issuer_overridden.set(true);
                                            realm_issuer.set(value);
                                        }
                                    } }
                                    small { class: "field-help", "Generated from the current console URL and slug. Edit it if your public issuer is different." }
                            }
                        }
                        if let Some(error) = realm_error() { p { class: "error-text", role: "alert", "{error}" } }
                        div { class: "form-actions",
                            button { class: "button", r#type: "button", onclick: move |_| creating_realm.set(false), "Cancel" }
                            button { class: "button button-primary", r#type: "submit", "Create Realm" }
                        }
                    }
                }
                section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Realms" } }
                    match realms() {
                        None => rsx! { LoadingTable { rows: 3 } },
                        Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                        Some(Ok(items)) if items.is_empty() => rsx! { p { class: "panel-body", "No Realms are owned by this Tenant." } },
                        Some(Ok(items)) => rsx! { div { class: "realm-card-grid", for realm in items {
                            article { class: "realm-card", key: "{realm.id}",
                                div { class: "realm-card-head",
                                    Link { class: "entity-link", to: Route::TenantRealm { tenant_id: tenant_id.clone(), realm_id: realm.id.clone() }, h3 { "{realm.name}" } }
                                    StatusBadge { label: realm.status.clone(), tone: if realm.status == "active" { "success".to_string() } else { "warning".to_string() } }
                                }
                                p { class: "mono", "{realm.issuer}" }
                                div { class: "realm-card-meta", span { class: "field-help", "{realm.slug}" } Link { class: "entity-link", to: Route::TenantRealm { tenant_id: tenant_id.clone(), realm_id: realm.id.clone() }, "Open Realm →" } }
                                button { class: "button", onclick: {
                                    let realm_id = realm.id.clone();
                                    let current_name = realm.name.clone();
                                    let current_status = realm.status.clone();
                                    move |_| {
                                        if editing_realm().as_deref() == Some(realm_id.as_str()) {
                                            editing_realm.set(None);
                                        } else {
                                            edit_realm_error.set(None);
                                            edit_realm_name.set(current_name.clone());
                                            edit_realm_status.set(current_status.clone());
                                            editing_realm.set(Some(realm_id.clone()));
                                        }
                                    }
                                }, if editing_realm().as_deref() == Some(realm.id.as_str()) { "Cancel Edit" } else { "Edit Realm" } }
                                if editing_realm().as_deref() == Some(realm.id.as_str()) {
                                    form { class: "form-grid", onsubmit: {
                                        let tenant_id = tenant_id.clone();
                                        let realm_id = realm.id.clone();
                                        let expected_config_revision = realm.config_revision;
                                        move |event: FormEvent| {
                                            event.prevent_default();
                                            edit_realm_error.set(None);
                                            let tenant_id = tenant_id.clone();
                                            let realm_id = realm_id.clone();
                                            let input = UpdateTenantRealm { expected_config_revision, name: Some(edit_realm_name().trim().to_owned()), status: Some(edit_realm_status()) };
                                            spawn(async move {
                                                match update_tenant_realm(tenant_id, realm_id, input).await {
                                                    Ok(_) => { editing_realm.set(None); realms.restart(); }
                                                    Err(error) => edit_realm_error.set(Some(crate::state::safe_error_message(&error))),
                                                }
                                            });
                                        }
                                    },
                                        label { class: "field", span { "Realm Name" } input { class: "text-input", required: true, value: edit_realm_name, oninput: move |event| edit_realm_name.set(event.value()) } }
                                        label { class: "field", span { "Lifecycle" } select { class: "select-input", value: edit_realm_status, onchange: move |event| edit_realm_status.set(event.value()), option { value: "active", "Active" } option { value: "disabled", "Disabled" } } }
                                        div { class: "form-actions full", button { class: "button button-primary", r#type: "submit", "Save Realm" } }
                                    }
                                    if let Some(error) = edit_realm_error() { p { class: "error-text", role: "alert", "{error}" } }
                                }
                            }
                        } } },
                    }
                }
            },
        }
    }
}

/// A generic list-row table for `DirectoryEntry`-shaped collections (Tenant Groups, Realm Groups).
#[component]
pub(crate) fn DirectoryRows(
    entries: Vec<crate::api::identity::DirectoryEntry>,
    empty: String,
) -> Element {
    if entries.is_empty() {
        return rsx! { p { class: "panel-body", "{empty}" } };
    }
    rsx! { div { class: "table-wrap", table { class: "data-table", thead { tr { th { "Name" } th { "Members" } th { "Lifecycle" } } }
        tbody { for group in entries { tr { key: "{group.id}", td { "{group.name}" div { class: "field-help", "{group.slug}" } } td { "{group.member_count}" } td { StatusBadge { label: group.status, tone: "success".to_string() } } } } }
    } } }
}

/// A code the caller does not hold is not offered as an action — the server's live check remains
/// the actual authorization boundary; this only avoids rendering a control that would 403.
pub(crate) fn can(permissions: &[String], code: &str) -> bool {
    permissions.iter().any(|permission| permission == code)
}

#[cfg(test)]
mod tests {
    use crate::routes::Route;

    const SOURCE: &str = include_str!("identity_console.rs");

    #[test]
    fn tenant_switching_selects_server_context_before_entering_the_tenant_route() {
        let selector = SOURCE
            .split("fn TenantSelectionLink")
            .nth(1)
            .and_then(|source| source.split("pub fn TenantPage").next())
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
            .and_then(|source| source.split("pub fn TenantPage").next())
            .expect("Tenant selection control exists");
        assert!(selector.contains("navigator.push(Route::Tenant { tenant_id })"));
        assert!(!selector.contains("use_context_provider"));
    }

    #[test]
    fn managed_shell_has_one_top_bar_tenant_selector_and_no_duplicate_overview_action() {
        let shell = SOURCE
            .split("fn ManagementShell")
            .nth(1)
            .and_then(|source| source.split("fn TenantPicker").next())
            .expect("management shell exists");
        let picker = SOURCE
            .split("fn TenantPicker")
            .nth(1)
            .and_then(|source| source.split("fn TenantManagementNavigation").next())
            .expect("tenant picker exists");
        let tenant_page = SOURCE
            .split("pub fn TenantPage")
            .nth(1)
            .and_then(|source| source.split("pub(crate) fn DirectoryRows").next())
            .expect("tenant overview exists");
        assert!(shell.contains("TenantPicker"));
        assert!(!shell.contains("TenantSelectionLink"));
        assert!(picker.contains("select {"));
        assert!(picker.contains("select_tenant(tenant_id.clone()).await"));
        assert!(!tenant_page.contains("Select Tenant"));
        assert!(!tenant_page.contains("Switch Tenant"));
    }

    #[test]
    fn managed_shell_places_the_only_tenant_selector_in_the_sidebar() {
        let shell = SOURCE
            .split("fn ManagementShell")
            .nth(1)
            .and_then(|source| source.split("fn TenantPicker").next())
            .expect("management shell exists");
        assert!(shell.contains("sidebar-tenant-picker"));
        assert!(shell.contains("TenantPicker"));
        let sidebar = shell
            .split("aside { class: \"app-sidebar\"")
            .nth(1)
            .and_then(|source| source.split("main { class: \"app-main\"").next())
            .expect("sidebar exists");
        assert!(!sidebar.contains("Route::Tenants"));
        assert!(!shell.contains("topbar-actions"));
    }

    #[test]
    fn top_bar_uses_a_linked_ancestor_current_page_breadcrumb() {
        let shell = SOURCE
            .split("fn ManagementShell")
            .nth(1)
            .and_then(|source| source.split("fn breadcrumb").next())
            .expect("management shell exists");
        assert!(shell.contains("ConsoleBreadcrumb"));
        assert!(shell.contains("managed_breadcrumbs"));
        let topbar = shell
            .split("header { class: \"topbar\"")
            .nth(1)
            .expect("top bar exists");
        assert!(!topbar.contains("TenantPicker"));
    }

    #[test]
    fn management_breadcrumbs_link_ancestors_and_mark_the_current_page() {
        let items = super::managed_breadcrumbs(&Route::TenantUsers {
            tenant_id: "tenant-a".to_string(),
        });
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].label, "Auth360");
        assert!(items[0].destination.is_some());
        assert_eq!(items[1].label, "Management");
        assert!(items[1].destination.is_some());
        assert_eq!(items[2].label, "Management Users");
        assert!(items[2].destination.is_none());
    }

    #[test]
    fn realm_creation_keeps_generated_identifiers_editable() {
        let tenant_page = SOURCE
            .split("pub fn TenantPage")
            .nth(1)
            .and_then(|source| source.split("pub(crate) fn DirectoryRows").next())
            .expect("tenant overview exists");
        assert!(tenant_page.contains("slug_from_name"));
        assert!(tenant_page.contains("issuer_from_origin"));
        assert!(tenant_page.contains("slug_overridden"));
        assert!(tenant_page.contains("issuer_overridden"));
    }

    #[test]
    fn managed_realms_are_updated_with_their_current_config_revision() {
        let tenant_page = SOURCE
            .split("pub fn TenantPage")
            .nth(1)
            .and_then(|source| source.split("pub(crate) fn DirectoryRows").next())
            .expect("tenant overview exists");
        assert!(tenant_page.contains("UpdateTenantRealm"));
        assert!(tenant_page.contains("expected_config_revision"));
        assert!(tenant_page.contains("Save Realm"));
        assert!(tenant_page.contains("safe_error_message"));
    }

    #[test]
    fn standalone_shell_exposes_no_tenant_fleet_navigation_or_management_directories() {
        let standalone = SOURCE
            .split("fn StandaloneShell")
            .nth(1)
            .and_then(|source| source.split("pub fn TenantsPage").next())
            .expect("standalone shell exists");
        assert!(standalone.contains("StandaloneRealm"));
        assert!(!standalone.contains("Route::Tenants"));
        assert!(!standalone.contains("list_tenants"));
        assert!(!standalone.contains("Route::TenantUsers"));
        assert!(!standalone.contains("Route::TenantGroups"));
    }
}
