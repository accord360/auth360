//! Realm User and Realm Group listing — the shared Overview/Users/Groups sections.

use dioxus::prelude::*;
use shared::RealmOnboardingState;

use crate::{
    api::identity::{
        CreateOnboardingClient, CreateOnboardingCredential, CreateRealmGroup, CreateRealmUser,
        create_onboarding_client, create_onboarding_credential, create_realm_group,
        create_realm_user, create_standalone_onboarding_client,
        create_standalone_onboarding_credential, create_standalone_realm_group,
        create_standalone_realm_user, list_realm_groups, list_realm_users,
        list_standalone_realm_groups, list_standalone_realm_users, rotate_onboarding_signing_key,
        rotate_standalone_onboarding_signing_key, standalone_realm_onboarding,
        tenant_realm_onboarding,
    },
    components::{
        button::Button,
        compositions::{ErrorState, LoadingTable, StatusBadge},
    },
    features::realm::{RealmContext, RealmSection, resolve_permissions},
    form_values::slug_from_name,
    routes::Route,
};

/// The first Realm screen is an integration quick-start. Only the safe onboarding projection is
/// fetched for SSR; a Client secret remains in a short-lived action signal and never joins this
/// future or hydration data.
#[component]
pub fn RealmOnboardingPage(context: RealmContext) -> Element {
    let load_context = context.clone();
    let mut summary = use_server_future(move || {
        let context = load_context.clone();
        async move {
            match context.tenant_id {
                Some(tenant) => tenant_realm_onboarding(tenant, context.realm_id).await,
                None => standalone_realm_onboarding(context.realm_id).await,
            }
        }
    })?;
    let mut create_name = use_signal(String::new);
    let mut create_type = use_signal(|| "native".to_string());
    let mut callback = use_signal(String::new);
    let mut created_secret = use_signal(|| None::<String>);
    let mut form_error = use_signal(|| None::<String>);
    let creation_context = context.clone();
    let key_context = context.clone();
    rsx! {
        match summary() {
            None => rsx! { LoadingTable { rows: 6 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(data)) => rsx! {
                header { class: "console-hero",
                    div { p { class: "console-eyebrow", "Realm OAuth quick start" } h1 { class: "page-title", "{data.realm.name}" } p { class: "page-description", "Configure an application connection. Realm Users are separate from management Users." } }
                }
                section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Connection details" } } div { class: "panel-body", div { class: "form-grid", for endpoint in data.endpoints { div { class: "field", span { "{endpoint.code}" } if endpoint.available { code { class: "mono", "{endpoint.url.clone().unwrap_or_default()}" } } else { span { class: "field-help", "Unavailable until the Realm is ready" } } } } } } }
                section { class: "panel", style: "margin-top: 1rem",
                    div { class: "panel-header", h2 { class: "panel-title", "Readiness checklist" } }
                    div { class: "panel-body",
                        ul { class: "onboarding-checklist", for item in data.checklist {
                            li { class: "onboarding-checklist-item",
                                div { class: "onboarding-checklist-heading",
                                    strong { "{checklist_title(&item.code)}" }
                                    span { class: "field-help", "{checklist_state(item.state)}" }
                                }
                                p { "{item.explanation}" }
                                if let Some(action) = item.action {
                                    if action == "users" {
                                        p { class: "field-help",
                                            "Next: "
                                            match context.tenant_id.clone() {
                                                Some(tenant_id) => rsx! { Link { to: Route::TenantRealmUsers { tenant_id, realm_id: context.realm_id.clone() }, "{checklist_action(&action)}" } },
                                                None => rsx! { Link { to: Route::StandaloneRealmUsers { realm_id: context.realm_id.clone() }, "{checklist_action(&action)}" } },
                                            }
                                        }
                                    } else {
                                        p { class: "field-help", "Next: {checklist_action(&action)}" }
                                    }
                                }
                            }
                        } }
                    }
                }
                if data.active_signing_key_count == 0 && crate::features::realm::can(&context, "keys:rotate") { section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Activate signing" } } div { class: "panel-body", p { "Generate an ES256 signing key using the configured local development backend." } Button { onclick: move |_| { let context=key_context.clone(); spawn(async move { let result=match context.tenant_id { Some(tenant)=>rotate_onboarding_signing_key(tenant,context.realm_id).await, None=>rotate_standalone_onboarding_signing_key(context.realm_id).await }; match result { Ok(_)=>summary.restart(), Err(error)=>form_error.set(Some(crate::state::safe_error_message(&error))), } }); }, "Generate signing key" } } } }
                section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Token security" } } div { class: "panel-body", p { "Access token lifetime: {data.realm.security.access_token_ttl_seconds} seconds" } p { "Refresh token lifetime: {data.realm.security.refresh_token_ttl_seconds} seconds. Rotation is required." } } }
                section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Create an OAuth application" } } div { class: "panel-body",
                    form { onsubmit: move |event| { event.prevent_default(); form_error.set(None); let kind = match create_type().as_str() { "native" => shared::OAuthApplicationType::Native, "single_page_web" => shared::OAuthApplicationType::SinglePageWeb, "regular_web" => shared::OAuthApplicationType::RegularWeb, _ => shared::OAuthApplicationType::MachineToMachine }; let needs_callback=kind != shared::OAuthApplicationType::MachineToMachine; let input=CreateOnboardingClient{name:create_name().trim().to_owned(),application_type:kind,callback_uri:needs_callback.then(||callback().trim().to_owned()),require_dpop:false}; let context=creation_context.clone(); spawn(async move { let realm_id=context.realm_id.clone(); let tenant=context.tenant_id.clone(); let result=match tenant.clone() { Some(tenant)=>create_onboarding_client(tenant,realm_id.clone(),input).await, None=>create_standalone_onboarding_client(realm_id.clone(),input).await}; match result { Ok(client)=>{ if client.client_type==shared::OAuthClientType::Confidential { let credential=match tenant { Some(tenant)=>create_onboarding_credential(tenant,realm_id,client.id,CreateOnboardingCredential{expires_at:None}).await, None=>create_standalone_onboarding_credential(realm_id,client.id,CreateOnboardingCredential{expires_at:None}).await}; match credential { Ok(value)=>created_secret.set(Some(value.secret.0)), Err(error)=>form_error.set(Some(crate::state::safe_error_message(&error))), } } create_name.set(String::new()); callback.set(String::new()); summary.restart(); }, Err(error)=>form_error.set(Some(crate::state::safe_error_message(&error))), } }); },
                        div { class: "form-grid", label { class: "field", span { "Application name" } input { class: "text-input", required: true, value: create_name, oninput: move |event| create_name.set(event.value()) } } label { class: "field", span { "Application type" } select { class: "text-input", value: create_type, onchange: move |event| create_type.set(event.value()), option { value: "native", "Native" } option { value: "single_page_web", "Single-Page Web Application" } option { value: "regular_web", "Regular Web Application" } option { value: "machine_to_machine", "Machine-to-Machine" } } } label { class: "field", span { "Exact callback URI (interactive clients)" } input { class: "text-input mono", value: callback, oninput: move |event| callback.set(event.value()), placeholder: "http://localhost:3000/callback" } } }
                        if let Some(error)=form_error() { p { class: "error-text", role: "alert", "{error}" } }
                        div { class: "form-actions", button { class: "button", r#type: "submit", "Create application" } }
                    }
                    if let Some(secret)=created_secret() { div { class: "notice", role: "status", p { "Copy this client secret now; it cannot be shown again." } code { class: "mono", "{secret}" } } }
                } }
                section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Run a flow" } } div { class: "panel-body", pre { class: "mono", "# Machine client (use the token endpoint above)\ncurl --fail --silent --show-error --user \"$CLIENT_ID:$CLIENT_SECRET\" --data-urlencode grant_type=client_credentials --data-urlencode \"scope=$SCOPE\" \"$TOKEN_ENDPOINT\"\n\n# Interactive client: generate a local S256 verifier/challenge, then exchange the returned code\ncurl --fail --silent --show-error --data-urlencode grant_type=authorization_code --data-urlencode \"code=$AUTHORIZATION_CODE\" --data-urlencode \"code_verifier=$PKCE_VERIFIER\" --data-urlencode \"redirect_uri=$REDIRECT_URI\" \"$TOKEN_ENDPOINT\"" } p { class: "field-help", "Values are shell variables or trusted endpoint values only. Tokens, codes, verifiers, and secrets are never included in rendered onboarding state." } } }
            },
        }
    }
}

fn checklist_title(code: &str) -> &'static str {
    match code {
        "signing_key" => "Signing key",
        "resource_scope" => "Protected resource and scope",
        "client" => "OAuth application",
        "client_scope" => "Application scope access",
        "client_callback" => "Application callback URL",
        "test_user" => "Test Realm User",
        "interactive_ready" => "Interactive sign-in",
        "machine_ready" => "Machine-to-machine access",
        _ => "Setup requirement",
    }
}

fn checklist_state(state: RealmOnboardingState) -> &'static str {
    match state {
        RealmOnboardingState::Complete => "Ready",
        RealmOnboardingState::Incomplete => "Action needed",
        RealmOnboardingState::Blocked => "Permission required",
        RealmOnboardingState::NotApplicable => "Not required",
    }
}

fn checklist_action(action: &str) -> &'static str {
    match action {
        "keys" => "Create or activate a signing key",
        "resources" => "Create a protected resource and scope",
        "clients" => "Create or configure an OAuth application",
        "users" => "Provision or create a Realm User",
        _ => "Complete the required setup",
    }
}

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

#[cfg(test)]
mod tests {
    use shared::RealmOnboardingState;

    use super::{checklist_action, checklist_state, checklist_title};

    #[test]
    fn checklist_copy_hides_internal_codes_and_debug_state_names() {
        assert_eq!(checklist_title("signing_key"), "Signing key");
        assert_eq!(
            checklist_title("resource_scope"),
            "Protected resource and scope"
        );
        assert_eq!(checklist_state(RealmOnboardingState::Complete), "Ready");
        assert_eq!(
            checklist_state(RealmOnboardingState::Blocked),
            "Permission required"
        );
        assert_eq!(
            checklist_action("clients"),
            "Create or configure an OAuth application"
        );
    }
}
