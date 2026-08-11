//! Realm User administration backed by the Principal identity management API.

use dioxus::prelude::*;
use shared::{
    AuditEventQuery, ConsoleCapability, ConsolePermission, CreateUserIdentifierRequest,
    CreateUserRequest, PasswordCredentialStatus, PrincipalStatus, RemoveUserIdentifierRequest,
    RevokeUserCredentialRequest, SecretInput, SetUserPasswordRequest, UpdateUserIdentifierRequest,
    UpdateUserRequest, UserCollectionQuery, UserDetail, UserIdentifierKind, UserLifecycleRequest,
};

use crate::{
    api::server_functions::{
        add_user_identifier, create_user, disable_user, enable_user, get_user, list_audit_events,
        list_user_credentials, list_users, remove_user_identifier, revoke_user_credential,
        set_user_password, update_user, update_user_identifier,
    },
    components::{
        button::{Button, ButtonVariant},
        compositions::{
            CollectionPager, CopyField, DestructiveAction, DestructiveActionDialog, EmptyState,
            ErrorState, JsonInspector, LoadingTable, StatusBadge, UnavailableState,
        },
    },
    routes::{AuditRouteQuery, CollectionRouteQuery, RealmId, Route, UserId},
    state::{CapabilityContext, OperatorStateContext, decode_control_error, safe_error_message},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserAccessState {
    Available,
    Unsupported,
    Forbidden,
}

fn user_access_state(supported: bool, permitted: bool) -> UserAccessState {
    if !supported {
        UserAccessState::Unsupported
    } else if !permitted {
        UserAccessState::Forbidden
    } else {
        UserAccessState::Available
    }
}

fn user_collection_request(query: &CollectionRouteQuery) -> UserCollectionQuery {
    UserCollectionQuery {
        cursor: query.cursor.clone(),
        limit: Some(25),
        status: match query.status.as_str() {
            "active" => Some(PrincipalStatus::Active),
            "disabled" => Some(PrincipalStatus::Disabled),
            _ => None,
        },
        email: (!query.search.trim().is_empty()).then(|| query.search.trim().to_owned()),
    }
}

const DISABLE_CONSEQUENCE: &str = "This prevents the User from being considered active. No general application login or Sessions exist to revoke. Audit history remains.";
const REVOKE_CREDENTIAL_CONSEQUENCE: &str = "This removes this User's password credential. No application sign-in or Session effect is claimed by this capability.";

#[component]
pub fn UsersPage(realm_id: RealmId, query: CollectionRouteQuery) -> Element {
    let capabilities = try_consume_context::<CapabilityContext>();
    let operator = try_consume_context::<OperatorStateContext>();
    let supported = capabilities
        .as_ref()
        .is_some_and(|value| value.supports(ConsoleCapability::UserRead));
    let can_read = operator
        .as_ref()
        .is_some_and(|value| value.permits(ConsolePermission::UserRead, Some(&realm_id.0)));
    match user_access_state(supported, can_read) {
        UserAccessState::Unsupported => {
            return rsx! { UnavailableState { capability: "Realm User administration".to_string() } };
        }
        UserAccessState::Forbidden => {
            return rsx! { ErrorState { message: "You are not permitted to read Users in this Realm".to_string(), request_id: None } };
        }
        UserAccessState::Available => {}
    }

    let can_manage = operator
        .as_ref()
        .is_some_and(|value| value.permits(ConsolePermission::UserManage, Some(&realm_id.0)));
    let can_password = capabilities
        .as_ref()
        .is_some_and(|value| value.supports(ConsoleCapability::UserPasswordCredentials))
        && operator.as_ref().is_some_and(|value| {
            value.permits(ConsolePermission::UserCredentialsManage, Some(&realm_id.0))
        });
    let request_realm = realm_id.0.clone();
    let request_query = query.clone();
    let mut users = use_server_future(move || {
        list_users(
            request_realm.clone(),
            user_collection_request(&request_query),
        )
    })?;
    let navigator = use_navigator();
    let mut creating = use_signal(|| false);
    let mut display_name = use_signal(String::new);
    let mut email = use_signal(String::new);
    let mut initial_password = use_signal(String::new);
    let mut mutation_error = use_signal(|| None::<String>);
    let mut display_name_error = use_signal(|| None::<String>);
    let mut email_error = use_signal(|| None::<String>);
    let mut password_error = use_signal(|| None::<String>);
    let mut submitting = use_signal(|| false);
    let mut email_filter = use_signal({
        let value = query.search.clone();
        move || value
    });
    let mut status_filter = use_signal({
        let value = query.status.clone();
        move || value
    });

    rsx! {
        header { class: "page-header",
            div { h1 { class: "page-title", "Users" } p { class: "page-description", "Realm-scoped human Principals. Email identifiers are unverified until a future verification capability exists." } }
            if can_manage { div { class: "page-actions", Button { onclick: move |_| creating.set(!creating()), if creating() { "Cancel" } else { "Create User" } } } }
        }
        form { class: "toolbar", onsubmit: { let realm_id = realm_id.clone(); move |event| { event.prevent_default(); navigator.replace(Route::Users { realm_id: realm_id.clone(), query: CollectionRouteQuery { search: email_filter().trim().into(), status: status_filter(), cursor: None } }); } },
            div { class: "filters",
                input { class: "text-input", aria_label: "Exact email", placeholder: "Exact email", value: email_filter, oninput: move |event| email_filter.set(event.value()) }
                select { class: "select-input", aria_label: "User status", value: status_filter, onchange: move |event| status_filter.set(event.value()), option { value: "", "All statuses" } option { value: "active", "Active" } option { value: "disabled", "Disabled" } }
            }
            Button { r#type: "submit", "Apply filters" }
        }
        if can_manage && creating() {
            section { class: "panel", style: "margin-bottom: 1rem",
                div { class: "panel-header", h2 { class: "panel-title", "Create User in {realm_id.0}" } }
                form { class: "panel-body", onsubmit: { let realm = realm_id.clone(); move |event| { event.prevent_default(); let input = CreateUserRequest { display_name: display_name().trim().into(), email: email().trim().into(), initial_password: can_password.then_some(initial_password()).filter(|value| !value.is_empty()).map(SecretInput) }; submitting.set(true); display_name_error.set(None); email_error.set(None); password_error.set(None); let realm = realm.clone(); spawn(async move { match create_user(realm.0.clone(), input).await { Ok(user) => { initial_password.set(String::new()); mutation_error.set(None); users.restart(); navigator.push(Route::UserDetail { realm_id: realm, user_id: UserId(user.id) }); }, Err(error) => { initial_password.set(String::new()); if let Some(failure) = decode_control_error(&error) { display_name_error.set(failure.field_message("display_name").map(str::to_owned)); email_error.set(failure.field_message("email").map(str::to_owned)); password_error.set(failure.field_message("initial_password").or_else(|| failure.field_message("password")).map(str::to_owned)); } mutation_error.set(Some(safe_error_message(&error))); } } submitting.set(false); }); } },
                    div { class: "form-grid",
                        label { class: "field", span { "Display name" } input { class: "text-input", required: true, maxlength: 200, autocomplete: "off", value: display_name, oninput: move |event| display_name.set(event.value()) } if let Some(error) = display_name_error() { span { class: "error-text", "{error}" } } }
                        label { class: "field", span { "Primary email" } input { class: "text-input", required: true, r#type: "email", autocomplete: "off", value: email, oninput: move |event| email.set(event.value()) } span { class: "field-help", "Stored as an unverified identifier; Auth360 sends no email in this change." } if let Some(error) = email_error() { span { class: "error-text", "{error}" } } }
                        if can_password { label { class: "field full", span { "Optional initial password" } input { class: "text-input", r#type: "password", minlength: 12, maxlength: 1024, autocomplete: "new-password", value: initial_password, oninput: move |event| initial_password.set(event.value()) } if let Some(error) = password_error() { span { class: "error-text", "{error}" } } } }
                    }
                    if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                    div { class: "form-actions", Button { r#type: "submit", disabled: submitting(), if submitting() { "Creating…" } else { "Create User" } } }
                }
            }
        }
        section { class: "panel",
            div { class: "panel-header", h2 { class: "panel-title", "Realm Users" } }
            match users() {
                None => rsx! { LoadingTable { rows: 7 } },
                Some(Err(error)) => rsx! { ErrorState { message: safe_error_message(&error), request_id: None } },
                Some(Ok(page)) if page.items.is_empty() => rsx! { EmptyState { title: "No Users".to_string(), description: "No Realm Users match the exact supported filters.".to_string() } },
                Some(Ok(page)) => { let next_cursor = page.next_cursor.clone(); rsx! {
                    div { class: "table-wrap", table { class: "data-table",
                        caption { class: "sr-only", "Realm Users" }
                        thead { tr { th { scope: "col", "User" } th { scope: "col", "Primary identifier" } th { scope: "col", "Status" } th { scope: "col", "Created" } th { scope: "col", "Updated" } } }
                        tbody { for user in page.items { tr { key: "{user.id}",
                            td { Link { class: "entity-link", to: Route::UserDetail { realm_id: realm_id.clone(), user_id: UserId(user.id.clone()) }, "{user.display_name}" } input { class: "text-input mono copy-value", aria_label: "Copy User ID", value: user.id.clone(), readonly: true } }
                            td { "{user.primary_identifier.value}" div { class: "field-help", "Unverified" } }
                            td { StatusBadge { label: status_label(user.status).to_string(), tone: status_tone(user.status).to_string() } }
                            td { "{user.created_at}" }
                            td { "{user.updated_at}" }
                        } } }
                    } }
                    CollectionPager { label: "User pages".to_string(), has_previous: query.cursor.is_some(), next_cursor, on_previous: move |_| navigator.go_back(), on_next: { let realm_id = realm_id.clone(); let base = query.clone(); move |cursor| { let mut next = base.clone(); next.cursor = Some(cursor); navigator.push(Route::Users { realm_id: realm_id.clone(), query: next }); } } }
                } },
            }
        }
    }
}

#[component]
pub fn UserDetailPage(realm_id: RealmId, user_id: UserId) -> Element {
    let capabilities = try_consume_context::<CapabilityContext>();
    let operator = try_consume_context::<OperatorStateContext>();
    let supported = capabilities
        .as_ref()
        .is_some_and(|value| value.supports(ConsoleCapability::UserRead));
    let can_read = operator
        .as_ref()
        .is_some_and(|value| value.permits(ConsolePermission::UserRead, Some(&realm_id.0)));
    match user_access_state(supported, can_read) {
        UserAccessState::Unsupported => {
            return rsx! { UnavailableState { capability: "Realm User administration".to_string() } };
        }
        UserAccessState::Forbidden => {
            return rsx! { ErrorState { message: "You are not permitted to read Users in this Realm".to_string(), request_id: None } };
        }
        UserAccessState::Available => {}
    }
    let realm = realm_id.0.clone();
    let id = user_id.0.clone();
    let user = use_server_future(move || get_user(realm.clone(), id.clone()))?;
    match user() {
        None => rsx! { LoadingTable { rows: 8 } },
        Some(Err(error)) => {
            rsx! { ErrorState { message: safe_error_message(&error), request_id: None } }
        }
        Some(Ok(user)) => rsx! { UserDetails { realm_id, initial: user } },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingAction {
    Disable,
    RevokeCredential(String),
}

#[component]
fn UserDetails(realm_id: RealmId, initial: UserDetail) -> Element {
    let capabilities = try_consume_context::<CapabilityContext>();
    let operator = try_consume_context::<OperatorStateContext>();
    let can_manage = operator
        .as_ref()
        .is_some_and(|value| value.permits(ConsolePermission::UserManage, Some(&realm_id.0)));
    let can_credentials = capabilities
        .as_ref()
        .is_some_and(|value| value.supports(ConsoleCapability::UserPasswordCredentials))
        && operator.as_ref().is_some_and(|value| {
            value.permits(ConsolePermission::UserCredentialsManage, Some(&realm_id.0))
        });
    let can_audit = operator
        .as_ref()
        .is_some_and(|value| value.permits(ConsolePermission::AuditRead, Some(&realm_id.0)));
    let realm_for_credentials = realm_id.0.clone();
    let user_for_credentials = initial.id.clone();
    let mut credentials = use_server_future(move || {
        let realm = realm_for_credentials.clone();
        let user = user_for_credentials.clone();
        async move {
            if can_credentials {
                list_user_credentials(realm, user).await
            } else {
                Ok(Vec::new())
            }
        }
    })?;
    let realm_for_audit = realm_id.0.clone();
    let user_for_audit = initial.id.clone();
    let activity = use_server_future(move || {
        let realm = realm_for_audit.clone();
        let user = user_for_audit.clone();
        async move {
            if can_audit {
                list_audit_events(
                    realm,
                    AuditEventQuery {
                        limit: Some(25),
                        object_type: Some("user".into()),
                        object_id: Some(user),
                        ..AuditEventQuery::default()
                    },
                )
                .await
            } else {
                Ok(shared::Page::empty())
            }
        }
    })?;
    let mut current = use_signal(|| initial);
    let mut display_name = use_signal(|| current().display_name.clone());
    let mut new_email = use_signal(String::new);
    let mut editing_identifier = use_signal(|| None::<String>);
    let mut edited_email = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut password_confirmation = use_signal(String::new);
    let mut mutation_error = use_signal(|| None::<String>);
    let mut pending = use_signal(|| None::<PendingAction>);
    let pending_value = pending();
    let value = current();
    let raw = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into());
    let dialog_action = pending_value.as_ref().map(|action| match action {
        PendingAction::Disable => DestructiveAction {
            title: "Disable User?".into(),
            realm: realm_id.0.clone(),
            environment: "current".into(),
            target_id: value.id.clone(),
            consequence: DISABLE_CONSEQUENCE.into(),
            confirm_label: "Disable User".into(),
        },
        PendingAction::RevokeCredential(id) => DestructiveAction {
            title: "Revoke password credential?".into(),
            realm: realm_id.0.clone(),
            environment: "current".into(),
            target_id: id.clone(),
            consequence: REVOKE_CREDENTIAL_CONSEQUENCE.into(),
            confirm_label: "Revoke credential".into(),
        },
    });

    rsx! {
        DestructiveActionDialog { action: dialog_action, on_open_change: move |open: bool| if !open { pending.set(None); }, on_confirm: { let realm = realm_id.0.clone(); let user_id = value.id.clone(); move |_| { let Some(action) = pending_value.clone() else { return; }; let revision = current().revision; pending.set(None); let realm = realm.clone(); let user_id = user_id.clone(); spawn(async move { let result = match action { PendingAction::Disable => disable_user(realm, user_id, UserLifecycleRequest { expected_revision: revision }).await.map(|updated| { current.set(updated); None }), PendingAction::RevokeCredential(id) => { let refresh_realm = realm.clone(); let refresh_user = user_id.clone(); revoke_user_credential(realm, user_id, id, RevokeUserCredentialRequest { expected_revision: revision }).await.map(|_| Some((refresh_realm, refresh_user))) } }; match result { Ok(Some((refresh_realm, refresh_user))) => { credentials.restart(); if let Ok(updated) = get_user(refresh_realm, refresh_user).await { current.set(updated); } }, Ok(None) => {}, Err(error) => mutation_error.set(Some(safe_error_message(&error))) } }); } } }
        header { class: "page-header",
            div { h1 { class: "page-title", "{value.display_name}" } p { class: "page-description", "Realm-scoped human Principal" } }
            div { class: "page-actions", StatusBadge { label: status_label(value.status).to_string(), tone: status_tone(value.status).to_string() } if can_manage && value.status == PrincipalStatus::Active { Button { variant: ButtonVariant::Destructive, onclick: move |_| pending.set(Some(PendingAction::Disable)), "Disable" } } if can_manage && value.status == PrincipalStatus::Disabled { Button { onclick: { let realm = realm_id.0.clone(); let user_id = value.id.clone(); move |_| { let revision = current().revision; let realm = realm.clone(); let user_id = user_id.clone(); spawn(async move { match enable_user(realm, user_id, UserLifecycleRequest { expected_revision: revision }).await { Ok(updated) => current.set(updated), Err(error) => mutation_error.set(Some(safe_error_message(&error))) } }); } }, "Re-enable" } } }
        }
        if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
        div { class: "detail-grid",
            section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Overview" } } div { class: "panel-body", CopyField { label: "User / Principal ID".to_string(), value: value.id.clone() } dl { class: "definition-list", dt { "Realm" } dd { class: "mono", "{value.realm_id}" } dt { "Principal kind" } dd { "User" } dt { "Revision" } dd { "{value.revision}" } dt { "Created" } dd { "{value.created_at}" } dt { "Updated" } dd { "{value.updated_at}" } } if can_manage { form { class: "form-grid", onsubmit: { let realm = realm_id.0.clone(); let user_id = value.id.clone(); move |event| { event.prevent_default(); let realm = realm.clone(); let user_id = user_id.clone(); let input = UpdateUserRequest { expected_revision: current().revision, display_name: display_name().trim().into() }; spawn(async move { match update_user(realm, user_id, input).await { Ok(updated) => current.set(updated), Err(error) => mutation_error.set(Some(safe_error_message(&error))) } }); } }, label { class: "field", span { "Display name" } input { class: "text-input", value: display_name, oninput: move |event| display_name.set(event.value()) } } Button { r#type: "submit", "Save profile" } } } } }
            section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Safe Raw / JSON" } } div { class: "panel-body", JsonInspector { value: raw, label: "Safe User management representation".to_string() } } }
        }
        section {
            class: "panel",
            style: "margin-top: 1rem",
            div { class: "panel-header",
                h2 { class: "panel-title", "Identifiers" }
            }
            div { class: "panel-body",
                div { class: "table-wrap",
                    table { class: "data-table",
                        thead {
                            tr {
                                th { scope: "col", "Kind" }
                                th { scope: "col", "Value" }
                                th { scope: "col", "Primary" }
                                th { scope: "col", "Verification" }
                                if can_manage { th { scope: "col", "Actions" } }
                            }
                        }
                        tbody {
                            for identifier in value.identifiers.clone() {
                                tr { key: "{identifier.id}",
                                    td { "Email" }
                                    td {
                                        "{identifier.value}"
                                        div { class: "mono", "{identifier.id}" }
                                    }
                                    td { if identifier.is_primary { "Primary" } else { "Secondary" } }
                                    td { if identifier.verified_at.is_some() { "Verified" } else { "Unverified" } }
                                    if can_manage {
                                        td {
                                            if editing_identifier().as_deref() == Some(identifier.id.as_str()) {
                                                form { class: "toolbar", onsubmit: { let realm = realm_id.0.clone(); let user_id = value.id.clone(); let identifier_id = identifier.id.clone(); move |event| { event.prevent_default(); let realm = realm.clone(); let user_id = user_id.clone(); let identifier_id = identifier_id.clone(); let input = UpdateUserIdentifierRequest { expected_revision: current().revision, value: Some(edited_email().trim().into()), make_primary: false }; spawn(async move { match update_user_identifier(realm, user_id, identifier_id, input).await { Ok(updated) => { current.set(updated); editing_identifier.set(None); edited_email.set(String::new()); }, Err(error) => mutation_error.set(Some(safe_error_message(&error))) } }); } }, input { class: "text-input", r#type: "email", required: true, value: edited_email, oninput: move |event| edited_email.set(event.value()) } Button { r#type: "submit", "Save" } Button { variant: ButtonVariant::Outline, onclick: move |_| { editing_identifier.set(None); edited_email.set(String::new()); }, "Cancel" } }
                                            } else if identifier.disabled_at.is_none() {
                                                Button { variant: ButtonVariant::Outline, onclick: { let identifier_id = identifier.id.clone(); let identifier_value = identifier.value.clone(); move |_| { editing_identifier.set(Some(identifier_id.clone())); edited_email.set(identifier_value.clone()); } }, "Edit value" }
                                            }
                                            if identifier.disabled_at.is_none() && !identifier.is_primary {
                                                Button {
                                                    variant: ButtonVariant::Outline,
                                                    onclick: {
                                                        let realm = realm_id.0.clone();
                                                        let user_id = value.id.clone();
                                                        let identifier_id = identifier.id.clone();
                                                        move |_| {
                                                            let realm = realm.clone();
                                                            let user_id = user_id.clone();
                                                            let identifier_id = identifier_id.clone();
                                                            let revision = current().revision;
                                                            spawn(async move {
                                                                match update_user_identifier(
                                                                    realm,
                                                                    user_id,
                                                                    identifier_id,
                                                                    UpdateUserIdentifierRequest {
                                                                        expected_revision: revision,
                                                                        value: None,
                                                                        make_primary: true,
                                                                    },
                                                                ).await {
                                                                    Ok(updated) => current.set(updated),
                                                                    Err(error) => mutation_error.set(Some(safe_error_message(&error))),
                                                                }
                                                            });
                                                        }
                                                    },
                                                    "Make primary"
                                                }
                                                Button {
                                                    variant: ButtonVariant::Destructive,
                                                    onclick: {
                                                        let realm = realm_id.0.clone();
                                                        let user_id = value.id.clone();
                                                        let identifier_id = identifier.id.clone();
                                                        move |_| {
                                                            let realm = realm.clone();
                                                            let user_id = user_id.clone();
                                                            let identifier_id = identifier_id.clone();
                                                            let revision = current().revision;
                                                            spawn(async move {
                                                                match remove_user_identifier(
                                                                    realm,
                                                                    user_id,
                                                                    identifier_id,
                                                                    RemoveUserIdentifierRequest { expected_revision: revision },
                                                                ).await {
                                                                    Ok(updated) => current.set(updated),
                                                                    Err(error) => mutation_error.set(Some(safe_error_message(&error))),
                                                                }
                                                            });
                                                        }
                                                    },
                                                    "Remove"
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if can_manage {
                    form {
                        class: "toolbar",
                        onsubmit: {
                            let realm = realm_id.0.clone();
                            let user_id = value.id.clone();
                            move |event| {
                                event.prevent_default();
                                let realm = realm.clone();
                                let user_id = user_id.clone();
                                let input = CreateUserIdentifierRequest {
                                    expected_revision: current().revision,
                                    kind: UserIdentifierKind::Email,
                                    value: new_email().trim().into(),
                                    make_primary: false,
                                };
                                spawn(async move {
                                    match add_user_identifier(realm, user_id, input).await {
                                        Ok(updated) => {
                                            current.set(updated);
                                            new_email.set(String::new());
                                        }
                                        Err(error) => mutation_error.set(Some(safe_error_message(&error))),
                                    }
                                });
                            }
                        },
                        input {
                            class: "text-input",
                            r#type: "email",
                            required: true,
                            placeholder: "Add secondary email",
                            value: new_email,
                            oninput: move |event| new_email.set(event.value())
                        }
                        Button { r#type: "submit", "Add identifier" }
                    }
                }
            }
        }
        if can_credentials { section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Credentials" } } div { class: "panel-body",
            match credentials() { None => rsx! { LoadingTable { rows: 2 } }, Some(Err(error)) => rsx! { ErrorState { message: safe_error_message(&error), request_id: None } }, Some(Ok(items)) if items.is_empty() => rsx! { p { "No password credential is set." } }, Some(Ok(items)) => rsx! { div { class: "table-wrap", table { class: "data-table", thead { tr { th { scope: "col", "Credential" } th { scope: "col", "Status" } th { scope: "col", "Created" } th { scope: "col", "Revoked" } th { scope: "col", "Action" } } } tbody { for item in items { tr { key: "{item.id}", td { class: "mono", "{item.id}" } td { "{item.status:?}" } td { "{item.created_at}" } td { if let Some(revoked_at) = item.revoked_at { "{revoked_at}" } else { "—" } } td { if item.status == PasswordCredentialStatus::Active { Button { variant: ButtonVariant::Destructive, onclick: { let id = item.id.clone(); move |_| pending.set(Some(PendingAction::RevokeCredential(id.clone()))) }, "Revoke" } } } } } } } } }, }
            form { class: "form-grid", onsubmit: { let realm = realm_id.0.clone(); let user_id = value.id.clone(); move |event| { event.prevent_default(); if password() != password_confirmation() { mutation_error.set(Some("Password confirmation does not match".into())); password.set(String::new()); password_confirmation.set(String::new()); return; } let realm = realm.clone(); let user_id = user_id.clone(); let refresh_realm = realm.clone(); let refresh_user = user_id.clone(); let input = SetUserPasswordRequest { expected_revision: current().revision, password: SecretInput(password()) }; password.set(String::new()); password_confirmation.set(String::new()); spawn(async move { match set_user_password(realm, user_id, input).await { Ok(_) => { credentials.restart(); if let Ok(updated) = get_user(refresh_realm, refresh_user).await { current.set(updated); } }, Err(error) => mutation_error.set(Some(safe_error_message(&error))) } }); } }, label { class: "field", span { "Set or replace password" } input { class: "text-input", r#type: "password", minlength: 12, maxlength: 1024, autocomplete: "new-password", required: true, value: password, oninput: move |event| password.set(event.value()) } } label { class: "field", span { "Confirm password" } input { class: "text-input", r#type: "password", minlength: 12, maxlength: 1024, autocomplete: "new-password", required: true, value: password_confirmation, oninput: move |event| password_confirmation.set(event.value()) } } Button { r#type: "submit", "Set password" } }
        } } }
        if can_audit { section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Activity" } Link { class: "entity-link", to: Route::Audit { realm_id: realm_id.clone(), query: AuditRouteQuery { object_type: "user".into(), object_id: value.id.clone(), ..AuditRouteQuery::default() } }, "Open full audit log" } } div { class: "panel-body", match activity() { None => rsx! { LoadingTable { rows: 4 } }, Some(Err(error)) => rsx! { ErrorState { message: safe_error_message(&error), request_id: None } }, Some(Ok(page)) if page.items.is_empty() => rsx! { p { "No User activity has been recorded." } }, Some(Ok(page)) => rsx! { ul { for event in page.items { li { key: "{event.id}", strong { "{event.event_type}" } " — {event.occurred_at}" if let Some(actor) = event.actor_operator_id { " by " span { class: "mono", "{actor}" } } } } } } } } } }
    }
}

fn status_label(status: PrincipalStatus) -> &'static str {
    match status {
        PrincipalStatus::Active => "Active",
        PrincipalStatus::Disabled => "Disabled",
    }
}

fn status_tone(status: PrincipalStatus) -> &'static str {
    match status {
        PrincipalStatus::Active => "success",
        PrincipalStatus::Disabled => "danger",
    }
}

#[cfg(test)]
mod tests {
    use shared::{
        PrincipalKind, PrincipalStatus, UserDetail, UserIdentifierKind, UserIdentifierSummary,
    };

    use super::{
        DISABLE_CONSEQUENCE, REVOKE_CREDENTIAL_CONSEQUENCE, UserAccessState, status_label,
        status_tone, user_access_state, user_collection_request,
    };
    use crate::routes::CollectionRouteQuery;

    #[test]
    fn user_access_and_collection_filters_are_explicit() {
        assert_eq!(user_access_state(false, true), UserAccessState::Unsupported);
        assert_eq!(user_access_state(true, false), UserAccessState::Forbidden);
        assert_eq!(user_access_state(true, true), UserAccessState::Available);

        let request = user_collection_request(&CollectionRouteQuery {
            search: " Ada@Example.test ".into(),
            status: "active".into(),
            cursor: Some("opaque".into()),
        });
        assert_eq!(request.email.as_deref(), Some("Ada@Example.test"));
        assert_eq!(request.status, Some(PrincipalStatus::Active));
        assert_eq!(request.limit, Some(25));

        let unsupported = user_collection_request(&CollectionRouteQuery {
            status: "future-state".into(),
            ..CollectionRouteQuery::default()
        });
        assert_eq!(unsupported.status, None);
    }

    #[test]
    fn lifecycle_copy_does_not_claim_unimplemented_authentication_effects() {
        assert!(DISABLE_CONSEQUENCE.contains("No general application login or Sessions"));
        assert!(REVOKE_CREDENTIAL_CONSEQUENCE.contains("No application sign-in or Session effect"));
        assert!(!REVOKE_CREDENTIAL_CONSEQUENCE.contains("cannot sign in"));
    }

    #[test]
    fn user_status_copy_is_honest_about_current_lifecycle() {
        assert_eq!(status_label(PrincipalStatus::Active), "Active");
        assert_eq!(status_tone(PrincipalStatus::Disabled), "danger");
        let user = UserDetail {
            id: "usr_0123456789abcdef0123456789abcdef".into(),
            realm_id: "rlm_example".into(),
            kind: PrincipalKind::User,
            display_name: "Ada".into(),
            identifiers: vec![UserIdentifierSummary {
                id: "uid_example".into(),
                kind: UserIdentifierKind::Email,
                value: "ada@example.test".into(),
                is_primary: true,
                verified_at: None,
                created_at: "now".into(),
                updated_at: "now".into(),
                disabled_at: None,
            }],
            status: PrincipalStatus::Active,
            revision: 1,
            created_at: "now".into(),
            updated_at: "now".into(),
        };
        let raw = serde_json::to_string(&user).unwrap();
        assert!(!raw.contains("password"));
        assert!(!raw.contains("hash"));
        assert!(!raw.contains("last_used"));
    }
}
