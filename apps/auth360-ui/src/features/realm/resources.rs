//! Realm Resource Servers: protected audiences and their scopes.
//!
//! A Resource Server is Realm-owned OAuth protocol state — the same kind of thing an OAuth Client
//! is — so it gets its own dedicated destination rather than living inside the Realm quick start
//! (`realm-oauth-onboarding` spec, "Navigate Realm-owned OAuth administration separately").

use dioxus::prelude::*;
use shared::LifecycleStatus;

use crate::{
    api::identity::{
        CreateOnboardingResource, CreateOnboardingScope, OnboardingResource,
        UpdateOnboardingResource, UpdateOnboardingScope, create_onboarding_resource,
        create_onboarding_scope, create_standalone_onboarding_resource,
        create_standalone_onboarding_scope, delete_onboarding_resource, delete_onboarding_scope,
        delete_standalone_onboarding_resource, delete_standalone_onboarding_scope,
        list_onboarding_resources, list_standalone_onboarding_resources,
        update_onboarding_resource, update_onboarding_scope, update_standalone_onboarding_resource,
        update_standalone_onboarding_scope,
    },
    components::{
        button::{Button, ButtonVariant},
        checkbox::Checkbox,
        compositions::{ErrorState, LoadingTable, StatusBadge},
        input::Input,
    },
    features::realm::{RealmContext, can},
    routes::Route,
};

#[component]
pub fn RealmResourcesPage(context: RealmContext) -> Element {
    // `context.realm_id` changes on a sidebar Realm switch while this component stays mounted —
    // see the comment on `RealmOnboardingPage`'s future in `overview.rs`.
    let mut resources = use_server_future(use_reactive!(|context| async move {
        match context.tenant_id.clone() {
            Some(tenant_id) => list_onboarding_resources(tenant_id, context.realm_id).await,
            None => list_standalone_onboarding_resources(context.realm_id).await,
        }
    }))?;
    let can_manage = can(&context, "resource:write");
    let create_context = context.clone();
    let mut creating = use_signal(|| false);
    let mut resource_name = use_signal(String::new);
    let mut resource_audience = use_signal(String::new);
    let mut resource_require_dpop = use_signal(|| false);
    let mut form_error = use_signal(|| None::<String>);

    rsx! {
        header { class: "console-hero",
            div {
                p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-widest uppercase", "Realm OAuth administration" }
                h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "Resource Servers" }
                p { class: "max-w-208 mt-[0.35rem] text-text-muted leading-[1.5]", "Protected audiences and the scopes OAuth Clients can be granted against them." }
            }
            div { class: "page-actions",
                if can_manage {
                    Button { variant: ButtonVariant::Secondary, onclick: move |_| creating.set(!creating()), if creating() { "Cancel" } else { "Create resource server" } }
                }
            }
        }
        if can_manage && creating() {
            section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-bottom: 1rem",
                div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Create resource server" } }
                div { class: "p-[1.1rem]",
                    form {
                        onsubmit: move |event| {
                            event.prevent_default();
                            form_error.set(None);
                            let context = create_context.clone();
                            let input = CreateOnboardingResource {
                                name: resource_name().trim().to_owned(),
                                audience: resource_audience().trim().to_owned(),
                                require_dpop: resource_require_dpop(),
                            };
                            spawn(async move {
                                let result = match context.tenant_id.clone() {
                                    Some(tenant_id) => create_onboarding_resource(tenant_id, context.realm_id, input).await,
                                    None => create_standalone_onboarding_resource(context.realm_id, input).await,
                                };
                                match result {
                                    Ok(_) => {
                                        resource_name.set(String::new());
                                        resource_audience.set(String::new());
                                        resource_require_dpop.set(false);
                                        creating.set(false);
                                        resources.restart();
                                    }
                                    Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                                }
                            });
                        },
                        div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                            label { class: "grid content-start gap-[0.38rem]", span { "Name" } Input { required: true, value: resource_name, oninput: move |event: FormEvent| resource_name.set(event.value()) } }
                            label { class: "grid content-start gap-[0.38rem]", span { "Audience" } Input { class: "font-mono", required: true, value: resource_audience, oninput: move |event: FormEvent| resource_audience.set(event.value()), placeholder: "https://api.example.com" } }
                            label { class: "field-inline", Checkbox { checked: resource_require_dpop(), on_checked_change: move |value: bool| resource_require_dpop.set(value) } span { "Require DPoP" } }
                        }
                        if let Some(error) = form_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                        div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { variant: ButtonVariant::Secondary, r#type: "submit", "Create resource server" } }
                    }
                }
            }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-(--shadow)",
            div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Resource servers" } }
            match resources() {
                None => rsx! { LoadingTable { rows: 4 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(items)) if items.is_empty() => rsx! { p { class: "p-[1.1rem]", "No resource servers are configured." } },
                Some(Ok(items)) => rsx! {
                    div { class: "p-[1.1rem]",
                        ul { class: "onboarding-checklist",
                            for resource in items {
                                ResourceRow { key: "{resource.id}", context: context.clone(), resource }
                            }
                        }
                    }
                },
            }
        }
    }
}

#[component]
fn ResourceRow(context: RealmContext, resource: OnboardingResource) -> Element {
    rsx! {
        li { class: "onboarding-checklist-item",
            div { class: "onboarding-checklist-heading",
                strong { "{resource.name}" }
                StatusBadge { label: resource_status_label(&resource.status).to_string(), tone: if resource.status == "disabled" { "warning".to_string() } else { "success".to_string() } }
            }
            p { class: "font-mono text-[0.76rem] text-text-muted leading-[1.4]", "{resource.audience}" }
            p { "{resource.scopes.len()} scope(s)" if resource.require_dpop { " · DPoP required" } }
            match context.tenant_id.clone() {
                Some(tenant_id) => rsx! { Link { class: "button", to: Route::TenantRealmResource { tenant_id, realm_id: context.realm_id.clone(), resource_id: resource.id.clone() }, "Manage" } },
                None => rsx! { Link { class: "button", to: Route::StandaloneRealmResource { realm_id: context.realm_id.clone(), resource_id: resource.id.clone() }, "Manage" } },
            }
        }
    }
}

/// The dedicated Resource Server detail page (`realm-management` spec, "Manage a Resource Server
/// and its scopes from a dedicated detail page"): revision-safe rename/audience/DPoP/status
/// editing, and per-scope rename/delete. Deleting the Resource Server or a scope is refused while
/// it still has a live dependent — a scope, or a Client's allowed-scope grant — rather than
/// cascading, so a Client's live token audience or requestable scopes can never narrow silently.
#[component]
pub fn RealmResourceDetailPage(context: RealmContext, resource_id: String) -> Element {
    // `context.realm_id` changes on a sidebar Realm switch while this component stays mounted —
    // see the comment on `RealmOnboardingPage`'s future in `overview.rs`. (`resource_id` doesn't
    // need to be a dependency: it's only used to find the target within the fetched list below,
    // not in the fetch itself.)
    let mut resources = use_server_future(use_reactive!(|context| async move {
        match context.tenant_id.clone() {
            Some(tenant_id) => list_onboarding_resources(tenant_id, context.realm_id).await,
            None => list_standalone_onboarding_resources(context.realm_id).await,
        }
    }))?;
    let found_id = resource_id.clone();
    rsx! {
        match resources() {
            None => rsx! { LoadingTable { rows: 6 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(items)) => {
                match items.into_iter().find(|item| item.id == found_id) {
                    Some(resource) => rsx! {
                        RealmResourceDetailView {
                            context: context.clone(),
                            resource,
                            on_refresh: move |()| resources.restart(),
                        }
                    },
                    None => rsx! {
                        ErrorState { message: "This resource server could not be found. It may have been removed.".to_string(), request_id: None }
                    },
                }
            }
        }
    }
}

#[component]
fn RealmResourceDetailView(
    context: RealmContext,
    resource: OnboardingResource,
    on_refresh: EventHandler<()>,
) -> Element {
    let can_manage = can(&context, "resource:write");
    let mut name = use_signal(|| resource.name.clone());
    let mut audience = use_signal(|| resource.audience.clone());
    let mut require_dpop = use_signal(|| resource.require_dpop);
    let mut status_active = use_signal(|| resource.status == "active");
    let mut form_error = use_signal(|| None::<String>);
    let mut delete_error = use_signal(|| None::<String>);
    let mut adding_scope = use_signal(|| false);
    let mut scope_name = use_signal(String::new);
    let mut scope_description = use_signal(String::new);
    let mut scope_error = use_signal(|| None::<String>);

    let update_context = context.clone();
    let update_resource_id = resource.id.clone();
    let delete_context = context.clone();
    let delete_resource_id = resource.id.clone();
    let create_scope_context = context.clone();
    let create_scope_resource_id = resource.id.clone();
    let expected_revision = resource.config_revision;
    let mut deleted = use_signal(|| false);

    if deleted() {
        return rsx! {
            section { class: "rounded-lg border border-border bg-surface shadow-(--shadow)",
                div { class: "p-[1.1rem]", p { role: "status", "\"{resource.name}\" was deleted. Use the sidebar to return to Resource Servers." } }
            }
        };
    }

    rsx! {
        header { class: "console-hero",
            div {
                p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-widest uppercase", "Realm OAuth administration" }
                h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "{resource.name}" }
                p { class: "max-w-208 mt-[0.35rem] text-text-muted leading-normal font-mono", "{resource.audience}" }
            }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-(--shadow)",
            div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Configuration" } }
            div { class: "p-[1.1rem]",
                if can_manage {
                    form { onsubmit: move |event| {
                            event.prevent_default();
                            form_error.set(None);
                            let context = update_context.clone();
                            let resource_id = update_resource_id.clone();
                            let input = UpdateOnboardingResource {
                                expected_revision,
                                name: name().trim().to_owned(),
                                audience: audience().trim().to_owned(),
                                require_dpop: require_dpop(),
                                status: if status_active() { LifecycleStatus::Active } else { LifecycleStatus::Disabled },
                            };
                            spawn(async move {
                                let result = match context.tenant_id.clone() {
                                    Some(tenant_id) => update_onboarding_resource(tenant_id, context.realm_id, resource_id, input).await,
                                    None => update_standalone_onboarding_resource(context.realm_id, resource_id, input).await,
                                };
                                match result {
                                    Ok(_) => on_refresh.call(()),
                                    Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                                }
                            });
                        },
                        div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                            label { class: "grid content-start gap-[0.38rem]", span { "Name" } Input { required: true, value: name, oninput: move |event: FormEvent| name.set(event.value()) } }
                            label { class: "grid content-start gap-[0.38rem]", span { "Audience" } Input { class: "font-mono", required: true, value: audience, oninput: move |event: FormEvent| audience.set(event.value()) } }
                            label { class: "field-inline", Checkbox { checked: require_dpop(), on_checked_change: move |value: bool| require_dpop.set(value) } span { "Require DPoP" } }
                            label { class: "field-inline", Checkbox { checked: status_active(), on_checked_change: move |value: bool| status_active.set(value) } span { "Active" } }
                        }
                        if let Some(error) = form_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                        div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { variant: ButtonVariant::Secondary, r#type: "submit", "Save changes" } }
                    }
                } else {
                    p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "{resource_status_label(&resource.status)}" if resource.require_dpop { " · DPoP required" } }
                }
                if can_manage {
                    div { style: "margin-top: 1rem",
                        Button {
                            variant: ButtonVariant::Secondary,
                            r#type: "button",
                            onclick: move |_| {
                                let context = delete_context.clone();
                                let resource_id = delete_resource_id.clone();
                                delete_error.set(None);
                                spawn(async move {
                                    let result = match context.tenant_id.clone() {
                                        Some(tenant_id) => delete_onboarding_resource(tenant_id, context.realm_id.clone(), resource_id).await,
                                        None => delete_standalone_onboarding_resource(context.realm_id.clone(), resource_id).await,
                                    };
                                    match result {
                                        Ok(()) => deleted.set(true),
                                        Err(error) => delete_error.set(Some(crate::state::safe_error_message(&error))),
                                    }
                                });
                            },
                            "Delete resource server"
                        }
                        if let Some(error) = delete_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                    }
                }
            }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem",
            div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Scopes" } }
            div { class: "p-[1.1rem]",
                if resource.scopes.is_empty() {
                    p { "No scopes configured." }
                } else {
                    ul { class: "chip-list",
                        for scope in resource.scopes.clone() {
                            ScopeRow {
                                key: "{scope.id}",
                                context: context.clone(),
                                resource_id: resource.id.clone(),
                                scope,
                                can_manage,
                                on_refresh: move |()| on_refresh.call(()),
                            }
                        }
                    }
                }
                if can_manage {
                    Button { variant: ButtonVariant::Secondary, onclick: move |_| adding_scope.set(!adding_scope()), if adding_scope() { "Cancel" } else { "Add scope" } }
                    if adding_scope() {
                        form {
                            onsubmit: move |event| {
                                event.prevent_default();
                                scope_error.set(None);
                                let context = create_scope_context.clone();
                                let resource_id = create_scope_resource_id.clone();
                                let input = CreateOnboardingScope {
                                    name: scope_name().trim().to_owned(),
                                    description: scope_description().trim().to_owned(),
                                };
                                spawn(async move {
                                    let result = match context.tenant_id.clone() {
                                        Some(tenant_id) => create_onboarding_scope(tenant_id, context.realm_id, resource_id, input).await,
                                        None => create_standalone_onboarding_scope(context.realm_id, resource_id, input).await,
                                    };
                                    match result {
                                        Ok(_) => {
                                            scope_name.set(String::new());
                                            scope_description.set(String::new());
                                            adding_scope.set(false);
                                            on_refresh.call(());
                                        }
                                        Err(error) => scope_error.set(Some(crate::state::safe_error_message(&error))),
                                    }
                                });
                            },
                            div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                                label { class: "grid content-start gap-[0.38rem]", span { "Scope name" } Input { class: "font-mono", required: true, value: scope_name, oninput: move |event: FormEvent| scope_name.set(event.value()), placeholder: "hello:read" } }
                                label { class: "grid content-start gap-[0.38rem]", span { "Description" } Input { required: true, value: scope_description, oninput: move |event: FormEvent| scope_description.set(event.value()) } }
                            }
                            if let Some(error) = scope_error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{error}" } }
                            div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { variant: ButtonVariant::Secondary, r#type: "submit", "Add scope" } }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn ScopeRow(
    context: RealmContext,
    resource_id: String,
    scope: crate::api::identity::OnboardingResourceScope,
    can_manage: bool,
    on_refresh: EventHandler<()>,
) -> Element {
    let mut editing = use_signal(|| false);
    let mut name = use_signal(|| scope.name.clone());
    let mut description = use_signal(|| scope.description.clone());
    let mut error = use_signal(|| None::<String>);
    let update_context = context.clone();
    let update_resource_id = resource_id.clone();
    let update_scope_id = scope.id.clone();
    let delete_context = context.clone();
    let delete_resource_id = resource_id.clone();
    let delete_scope_id = scope.id.clone();

    rsx! {
        li {
            if editing() {
                form { onsubmit: move |event| {
                        event.prevent_default();
                        error.set(None);
                        let context = update_context.clone();
                        let resource_id = update_resource_id.clone();
                        let scope_id = update_scope_id.clone();
                        let input = UpdateOnboardingScope { name: name().trim().to_owned(), description: description().trim().to_owned() };
                        spawn(async move {
                            let result = match context.tenant_id.clone() {
                                Some(tenant_id) => update_onboarding_scope(tenant_id, context.realm_id, resource_id, scope_id, input).await,
                                None => update_standalone_onboarding_scope(context.realm_id, resource_id, scope_id, input).await,
                            };
                            match result {
                                Ok(_) => { editing.set(false); on_refresh.call(()); }
                                Err(error_value) => error.set(Some(crate::state::safe_error_message(&error_value))),
                            }
                        });
                    },
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                        label { class: "grid content-start gap-[0.38rem]", span { "Scope name" } Input { class: "font-mono", required: true, value: name, oninput: move |event: FormEvent| name.set(event.value()) } }
                        label { class: "grid content-start gap-[0.38rem]", span { "Description" } Input { required: true, value: description, oninput: move |event: FormEvent| description.set(event.value()) } }
                    }
                    if let Some(message) = error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{message}" } }
                    div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border",
                        Button { variant: ButtonVariant::Secondary, r#type: "submit", "Save" }
                        Button { variant: ButtonVariant::Secondary, r#type: "button", onclick: move |_| editing.set(false), "Cancel" }
                    }
                }
            } else {
                code { class: "font-mono text-[0.76rem]", "{scope.name}" }
                span { class: "text-text-muted text-[0.72rem] leading-[1.4]", " — {scope.description}" }
                if can_manage {
                    Button { variant: ButtonVariant::Secondary, r#type: "button", onclick: move |_| editing.set(true), "Rename" }
                    Button {
                        variant: ButtonVariant::Secondary,
                        r#type: "button",
                        onclick: {
                            let context = delete_context.clone();
                            let resource_id = delete_resource_id.clone();
                            let scope_id = delete_scope_id.clone();
                            move |_| {
                                let context = context.clone();
                                let resource_id = resource_id.clone();
                                let scope_id = scope_id.clone();
                                error.set(None);
                                spawn(async move {
                                    let result = match context.tenant_id.clone() {
                                        Some(tenant_id) => delete_onboarding_scope(tenant_id, context.realm_id, resource_id, scope_id).await,
                                        None => delete_standalone_onboarding_scope(context.realm_id, resource_id, scope_id).await,
                                    };
                                    match result {
                                        Ok(()) => on_refresh.call(()),
                                        Err(error_value) => error.set(Some(crate::state::safe_error_message(&error_value))),
                                    }
                                });
                            }
                        },
                        "Delete"
                    }
                }
                if let Some(message) = error() { p { class: "text-danger text-[0.76rem]", role: "alert", "{message}" } }
            }
        }
    }
}

/// `OnboardingResource::status` carries the API's raw lifecycle value (`'active'` or `'disabled'`,
/// per the `resource_servers` table's CHECK constraint) as a plain `String`, not the typed
/// `LifecycleStatus` `overview.rs` uses elsewhere — so it was rendered directly and showed as
/// lowercase "active"/"disabled" instead of a proper label.
fn resource_status_label(status: &str) -> &'static str {
    match status {
        "disabled" => "Disabled",
        _ => "Active",
    }
}

#[cfg(test)]
mod tests {
    use dioxus::prelude::*;

    use super::RealmResourceDetailView;
    use crate::{api::identity::OnboardingResourceScope, features::realm::RealmContext};

    fn managed_context(permissions: Vec<&str>) -> RealmContext {
        RealmContext {
            tenant_id: Some("tnt_exact".to_string()),
            realm_id: "rlm_exact".to_string(),
            permissions: permissions.into_iter().map(str::to_string).collect(),
        }
    }

    fn resource(scopes: Vec<OnboardingResourceScope>) -> crate::api::identity::OnboardingResource {
        crate::api::identity::OnboardingResource {
            id: "res_exact".to_string(),
            name: "Hello API".to_string(),
            audience: "https://api.example.test".to_string(),
            status: "active".to_string(),
            require_dpop: false,
            config_revision: 1,
            scopes,
        }
    }

    /// `VirtualDom::new_with_props` needs a capture-free `fn` pointer and `EventHandler::new`
    /// needs a live Dioxus scope, so the dynamic fixtures are threaded through as props on this
    /// harness component rather than built directly in the plain-Rust `render` helper below.
    #[component]
    fn DetailHarness(context: RealmContext) -> Element {
        rsx! {
            RealmResourceDetailView {
                context,
                resource: resource(vec![OnboardingResourceScope {
                    id: "scp_exact".to_string(),
                    name: "hello:read".to_string(),
                    description: "Read hello".to_string(),
                }]),
                on_refresh: move |()| {},
            }
        }
    }

    fn render(context: RealmContext) -> String {
        let mut dom = VirtualDom::new_with_props(DetailHarness, DetailHarnessProps { context });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn resource_detail_shows_configuration_and_scopes_for_an_authorized_administrator() {
        let html = render(managed_context(vec!["resource:write"]));
        assert!(html.contains("hello:read"));
        assert!(html.contains("Read hello"));
        assert!(html.contains("Add scope"));
        assert!(html.contains("Save changes"));
        assert!(html.contains("Delete resource server"));
        assert!(html.contains("Rename"));
    }

    /// `OnboardingResource::status` carries the API's raw `'active'`/`'disabled'` value as a plain
    /// `String`; it must never reach the page as that literal.
    #[test]
    fn resource_status_renders_title_cased_not_as_the_raw_api_value() {
        let html = render(managed_context(vec!["resource:write"]));
        assert!(html.contains("Active"));
        assert!(!html.contains(">active<"));
    }

    #[test]
    fn resource_status_label_maps_every_known_api_value() {
        assert_eq!(super::resource_status_label("active"), "Active");
        assert_eq!(super::resource_status_label("disabled"), "Disabled");
    }

    /// `ResourceRow` renders a router `Link` this SSR harness cannot resolve without a router
    /// context, so its markup is pinned by source inspection instead - the same pattern
    /// `overview.rs`'s `ClientRow` test uses for its own "Manage" link. A bare `Link` with no
    /// class renders as unstyled text rather than a button.
    #[test]
    fn resource_row_manage_link_is_styled_as_a_button() {
        const SOURCE: &str = include_str!("resources.rs");
        let resource_row = SOURCE
            .split("fn ResourceRow(")
            .nth(1)
            .and_then(|source| source.split("fn RealmResourceDetailPage").next())
            .expect("ResourceRow exists");
        assert!(resource_row.contains("Route::TenantRealmResource"));
        assert!(resource_row.contains("Route::StandaloneRealmResource"));
        assert!(resource_row.contains("\"Manage\""));
        assert!(
            resource_row.contains(r#"Link { class: "button""#),
            "the Manage Link must carry the shared `.button` class or it renders as plain text"
        );
    }

    #[test]
    fn caller_without_manage_permission_sees_no_mutation_controls() {
        let html = render(managed_context(vec!["resource:read"]));
        assert!(!html.contains("Add scope"));
        assert!(!html.contains("Save changes"));
        assert!(!html.contains("Delete resource server"));
        assert!(!html.contains("Rename"));
    }
}
