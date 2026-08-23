//! Realm User and Realm Group listing — the shared Overview/Users/Groups sections.

use dioxus::prelude::*;

use crate::{
    api::identity::{
        CreateRealmGroup, CreateRealmUser, create_realm_group, create_realm_user,
        create_standalone_realm_group, create_standalone_realm_user, list_realm_groups,
        list_realm_users, list_standalone_realm_groups, list_standalone_realm_users,
    },
    components::{
        button::Button,
        compositions::{ErrorState, LoadingTable, StatusBadge},
    },
    features::realm::{RealmContext, RealmSection, resolve_permissions},
    form_values::slug_from_name,
    routes::Route,
};

#[component]
pub fn RealmListPage(context: RealmContext, #[props(default)] section: RealmSection) -> Element {
    let user_context = context.clone();
    let group_context = context.clone();
    let create_user_context = context.clone();
    let create_group_context = context.clone();
    let mut users = use_server_future(move || {
        let context = user_context.clone();
        async move {
            match context.tenant_id {
                Some(tenant_id) => list_realm_users(tenant_id, context.realm_id).await,
                None => list_standalone_realm_users(context.realm_id).await,
            }
        }
    })?;
    let mut groups = use_server_future(move || {
        let context = group_context.clone();
        async move {
            match context.tenant_id {
                Some(tenant_id) => list_realm_groups(tenant_id, context.realm_id).await,
                None => list_standalone_realm_groups(context.realm_id).await,
            }
        }
    })?;
    let mut creating_user = use_signal(|| false);
    let mut creating_group = use_signal(|| false);
    let mut user_name = use_signal(String::new);
    let mut user_email = use_signal(String::new);
    let mut group_name = use_signal(String::new);
    let mut group_slug = use_signal(String::new);
    let mut group_slug_overridden = use_signal(|| false);
    let mut form_error = use_signal(|| None::<String>);
    let title = match section {
        RealmSection::Overview => "Realm overview",
        RealmSection::Users => "Realm Users",
        RealmSection::Groups => "Realm Groups",
        RealmSection::Roles => "Realm Roles",
    };
    let shows_users = section != RealmSection::Groups;
    let shows_groups = section != RealmSection::Users;
    let can_manage_users = crate::features::realm::can(&context, "user:write");
    let can_manage_groups = crate::features::realm::can(&context, "group:write");
    let user_link_tenant = context.tenant_id.clone();
    let user_link_realm = context.realm_id.clone();
    let group_link_tenant = context.tenant_id.clone();
    let group_link_realm = context.realm_id.clone();
    rsx! {
        header { class: "console-hero",
            div { p { class: "console-eyebrow", "Realm Administration" } h1 { class: "page-title", "{title}" } p { class: "page-description", "Manage application identities, Groups, and access inside this isolated Realm. These identities are separate from Management Users." } }
            div { class: "page-actions",
                if shows_users && can_manage_users { Button { onclick: move |_| creating_user.set(!creating_user()), if creating_user() { "Cancel" } else { "Add Realm User" } } }
                if shows_groups && can_manage_groups { Button { onclick: move |_| creating_group.set(!creating_group()), if creating_group() { "Cancel" } else { "Create Group" } } }
            }
        }
        if shows_users && creating_user() {
            section { class: "panel", style: "margin-bottom: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Add Realm User" } } div { class: "panel-body",
                form { onsubmit: move |event| { event.prevent_default(); form_error.set(None); let context = create_user_context.clone(); let input = CreateRealmUser { display_name: user_name().trim().to_owned(), email: user_email().trim().to_owned() }; spawn(async move { let result = match context.tenant_id { Some(tenant_id) => create_realm_user(tenant_id, context.realm_id, input).await, None => create_standalone_realm_user(context.realm_id, input).await }; match result { Ok(_) => { user_name.set(String::new()); user_email.set(String::new()); creating_user.set(false); users.restart(); }, Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))), } }); },
                    div { class: "form-grid", label { class: "field", span { "Display name" } input { class: "text-input", required: true, value: user_name, oninput: move |event| user_name.set(event.value()) } } label { class: "field", span { "Email" } input { class: "text-input", r#type: "email", required: true, value: user_email, oninput: move |event| user_email.set(event.value()) } } }
                    if let Some(error) = form_error() { p { class: "error-text", role: "alert", "{error}" } } div { class: "form-actions", button { class: "button", r#type: "submit", "Add User" } }
                }
            } }
        }
        if shows_groups && creating_group() {
            section { class: "panel", style: "margin-bottom: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Create Realm Group" } } div { class: "panel-body",
                form { onsubmit: move |event| { event.prevent_default(); form_error.set(None); let context = create_group_context.clone(); let input = CreateRealmGroup { name: group_name().trim().to_owned(), slug: group_slug().trim().to_owned() }; spawn(async move { let result = match context.tenant_id { Some(tenant_id) => create_realm_group(tenant_id, context.realm_id, input).await, None => create_standalone_realm_group(context.realm_id, input).await }; match result { Ok(_) => { group_name.set(String::new()); group_slug.set(String::new()); group_slug_overridden.set(false); creating_group.set(false); groups.restart(); }, Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))), } }); },
                    div { class: "form-grid", label { class: "field", span { "Group name" } input { class: "text-input", required: true, value: group_name, oninput: move |event| { let value = event.value(); if !group_slug_overridden() { group_slug.set(slug_from_name(&value)); } group_name.set(value); } } } label { class: "field", span { "Group slug" } input { class: "text-input mono", required: true, value: group_slug, oninput: move |event| { let value = event.value(); if value.trim().is_empty() { group_slug_overridden.set(false); group_slug.set(slug_from_name(&group_name())); } else { group_slug_overridden.set(true); group_slug.set(value); } } } small { class: "field-help", "Generated from the name. Edit it if needed." } } }
                    if let Some(error) = form_error() { p { class: "error-text", role: "alert", "{error}" } } div { class: "form-actions", button { class: "button", r#type: "submit", "Create Group" } }
                }
            } }
        }
        if shows_users { section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Realm Users" } }
            match users() {
                None => rsx! { LoadingTable { rows: 4 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(items)) if items.is_empty() => rsx! { p { class: "panel-body", "No Realm Users are configured." } },
                Some(Ok(items)) => rsx! { div { class: "table-wrap", table { class: "data-table", thead { tr { th { "User" } th { "Identifier" } th { "Lifecycle" } } }
                    tbody { for user in items {
                        tr { key: "{user.id}",
                            td {
                                match user_link_tenant.clone() {
                                    Some(tenant_id) => rsx! { Link { class: "entity-link", to: Route::TenantRealmUser { tenant_id, realm_id: user_link_realm.clone(), realm_user_id: user.id.clone() }, "{user.display_name}" } },
                                    None => rsx! { Link { class: "entity-link", to: Route::StandaloneRealmUser { realm_id: user_link_realm.clone(), realm_user_id: user.id.clone() }, "{user.display_name}" } },
                                }
                                div { class: "field-help mono", "{user.id}" }
                            }
                            td { if let Some(identifier) = user.primary_identifier { "{identifier}" } else { "—" } }
                            td { StatusBadge { label: user.status, tone: "success".to_string() } }
                        }
                    } }
                } } },
            }
        } }
        if shows_groups { section { class: "panel", style: if shows_users { "margin-top: 1rem" } else { "" }, div { class: "panel-header", h2 { class: "panel-title", "Realm Groups" } }
            match groups() {
                None => rsx! { LoadingTable { rows: 4 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(entries)) if entries.is_empty() => rsx! { p { class: "panel-body", "No Realm Groups are configured." } },
                Some(Ok(entries)) => rsx! { div { class: "table-wrap", table { class: "data-table", thead { tr { th { "Name" } th { "Members" } th { "Lifecycle" } } }
                    tbody { for group in entries {
                        tr { key: "{group.id}",
                            td {
                                match group_link_tenant.clone() {
                                    Some(tenant_id) => rsx! { Link { class: "entity-link", to: Route::TenantRealmGroup { tenant_id, realm_id: group_link_realm.clone(), group_id: group.id.clone() }, "{group.name}" } },
                                    None => rsx! { Link { class: "entity-link", to: Route::StandaloneRealmGroup { realm_id: group_link_realm.clone(), group_id: group.id.clone() }, "{group.name}" } },
                                }
                                div { class: "field-help", "{group.slug}" }
                            }
                            td { "{group.member_count}" }
                            td { StatusBadge { label: group.status, tone: "success".to_string() } }
                        }
                    } }
                } } },
            }
        } }
    }
}

/// Builds the [`RealmContext`] a Realm screen renders under: which Tenant (if any) owns it, and
/// the caller's flat permission codes, resolved once so child forms and tables agree on capability.
pub(crate) fn use_realm_context(
    tenant_id: Option<String>,
    realm_id: String,
) -> Resource<RealmContext> {
    use_resource(move || {
        let tenant_id = tenant_id.clone();
        let realm_id = realm_id.clone();
        async move {
            let permissions = resolve_permissions(&tenant_id).await;
            RealmContext {
                tenant_id,
                realm_id,
                permissions,
            }
        }
    })
}
