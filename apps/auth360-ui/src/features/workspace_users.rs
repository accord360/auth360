//! Selected-Workspace User directory. Account security, administration, Realm
//! subjects, and application assignments stay visibly separate on detail.

use dioxus::prelude::*;
use shared::{
    ClientUserAssignmentStatus, CollectionQuery, ConsolePermission,
    CreateClientUserAssignmentRequest, CreateWorkspaceInvitationRequest,
    RevokeClientUserAssignmentRequest, WorkspaceMembershipRole, WorkspaceUserLifecycleRequest,
    WorkspaceUserStatus,
};

use crate::{
    api::server_functions::{
        change_workspace_user_lifecycle, create_client_user_assignment,
        create_workspace_invitation, get_workspace_user, list_client_user_assignments,
        list_workspace_invitations, list_workspace_users, revoke_client_user_assignment,
    },
    components::{
        button::Button,
        compositions::{EmptyState, ErrorState, InlineCopy, LoadingTable, StatusBadge},
    },
    routes::{Route, WorkspaceUserRouteId},
    state::{WorkspaceStateContext, safe_error_message},
};

fn selected_workspace() -> Option<(String, bool)> {
    let context = try_consume_context::<WorkspaceStateContext>()?;
    let value = (context.0)()?;
    let selected = value.selected_workspace?;
    let can_manage = context.permits(ConsolePermission::UserManage, None);
    Some((selected.workspace.id.0, can_manage))
}

#[component]
pub fn ClientUserAssignmentsPanel(
    workspace_id: String,
    client_id: String,
    can_manage: bool,
) -> Element {
    let assignment_workspace = workspace_id.clone();
    let assignment_client = client_id.clone();
    let mut assignments = use_server_future(move || {
        list_client_user_assignments(assignment_workspace.clone(), assignment_client.clone())
    })?;
    let user_workspace = workspace_id.clone();
    let mut users = use_server_future(move || {
        list_workspace_users(
            user_workspace.clone(),
            CollectionQuery {
                limit: Some(100),
                status: Some("active".into()),
                ..Default::default()
            },
        )
    })?;
    let mut selected_user = use_signal(String::new);
    let mut mutation_error = use_signal(|| None::<String>);
    let active_users = users()
        .and_then(Result::ok)
        .map(|page| page.items)
        .unwrap_or_default();
    rsx! {
        section { class: "panel", style: "margin-top: 1rem",
            div { class: "panel-header", h2 { class: "panel-title", "Application User assignments" } }
            div { class: "panel-body",
                p { class: "field-help", "An assignment allows this User to authenticate to this exact Client. It does not grant a console role or management permission." }
                if can_manage {
                    form { class: "toolbar", onsubmit: {
                        let workspace = workspace_id.clone();
                        let client = client_id.clone();
                        let candidates = active_users.clone();
                        move |event| {
                            event.prevent_default();
                            let workspace = workspace.clone();
                            let client = client.clone();
                            let selected = selected_user();
                            let candidate = candidates.iter().find(|user| user.id.as_ref() == selected).cloned();
                            if let Some(user) = candidate { spawn(async move {
                                match create_client_user_assignment(workspace, client, CreateClientUserAssignmentRequest { workspace_user_id: user.id, expected_user_revision: user.revision, metadata: None }).await {
                                    Ok(_) => { selected_user.set(String::new()); mutation_error.set(None); assignments.restart(); users.restart(); }
                                    Err(error) => mutation_error.set(Some(safe_error_message(&error))),
                                }
                            }); }
                        }
                    },
                        select { class: "select-input", required: true, value: selected_user, onchange: move |event| selected_user.set(event.value()),
                            option { value: "", "Select Workspace User" }
                            for user in active_users.clone() { option { key: "{user.id}", value: "{user.id}", "{user.display_name}" } }
                        }
                        Button { r#type: "submit", disabled: selected_user().is_empty(), "Assign to Client" }
                    }
                }
                if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                match assignments() {
                    None => rsx! { p { "Loading assignments…" } },
                    Some(Err(error)) => rsx! { p { class: "error-text", "{safe_error_message(&error)}" } },
                    Some(Ok(page)) if page.items.is_empty() => rsx! { p { "No Users are assigned to this Client." } },
                    Some(Ok(page)) => rsx! { ul { for assignment in page.items { li { key: "{assignment.id}",
                        Link { class: "entity-link", to: Route::WorkspaceUserDetail { workspace_user_id: WorkspaceUserRouteId(assignment.workspace_user_id.0.clone()) }, "{assignment.workspace_user_id}" }
                        " — {assignment.status:?}"
                        if can_manage && assignment.status == ClientUserAssignmentStatus::Active { Button { onclick: {
                            let workspace = workspace_id.clone();
                            let client = client_id.clone();
                            let assignment_id = assignment.id.0.clone();
                            let revision = assignment.revision;
                            move |_| { let workspace = workspace.clone(); let client = client.clone(); let assignment_id = assignment_id.clone(); spawn(async move {
                                match revoke_client_user_assignment(workspace, client, assignment_id, RevokeClientUserAssignmentRequest { expected_revision: revision }).await {
                                    Ok(_) => { mutation_error.set(None); assignments.restart(); }
                                    Err(error) => mutation_error.set(Some(safe_error_message(&error))),
                                }
                            }); }
                        }, "Revoke application access" } }
                    } } } },
                }
            }
        }
    }
}

#[component]
pub fn WorkspaceUsersPage() -> Element {
    let Some((workspace_id, can_manage)) = selected_workspace() else {
        return rsx! { EmptyState { title: "Select a workspace".to_string(), description: "Choose an active Workspace before opening its User directory.".to_string() } };
    };
    let list_workspace_id = workspace_id.clone();
    let mut users = use_server_future(move || {
        list_workspace_users(
            list_workspace_id.clone(),
            CollectionQuery {
                limit: Some(100),
                ..Default::default()
            },
        )
    })?;
    let invitation_workspace_id = workspace_id.clone();
    let mut invitations =
        use_server_future(move || list_workspace_invitations(invitation_workspace_id.clone()))?;
    let mut email = use_signal(String::new);
    let mut submitting = use_signal(|| false);
    let mut mutation_error = use_signal(|| None::<String>);

    rsx! {
        header { class: "page-header",
            div {
                h1 { class: "page-title", "Workspace Users" }
                p { class: "page-description", "One User per Account in this Workspace. Administration and application access are assigned independently." }
            }
        }
        if can_manage {
            section { class: "panel", style: "margin-bottom: 1rem",
                div { class: "panel-header", h2 { class: "panel-title", "Invite a User" } }
                form { class: "panel-body", onsubmit: move |event| {
                    event.prevent_default();
                    let target_email = email().trim().to_owned();
                    if target_email.is_empty() { return; }
                    let target_workspace = workspace_id.clone();
                    submitting.set(true);
                    mutation_error.set(None);
                    spawn(async move {
                        let result = create_workspace_invitation(
                            target_workspace,
                            CreateWorkspaceInvitationRequest {
                                email: target_email,
                                intended_membership_role: WorkspaceMembershipRole::Member,
                                role_ids: Vec::new(),
                                grants: Vec::new(),
                            },
                        ).await;
                        match result {
                            Ok(_) => {
                                email.set(String::new());
                                users.restart();
                                invitations.restart();
                            }
                            Err(error) => mutation_error.set(Some(safe_error_message(&error))),
                        }
                        submitting.set(false);
                    });
                },
                    label { class: "field", span { "Verified email" }
                        input { class: "text-input", r#type: "email", autocomplete: "email", required: true, maxlength: 320, value: email, oninput: move |event| email.set(event.value()) }
                        span { class: "field-help", "Existing Accounts receive access immediately. Unknown addresses receive a replaceable communication invitation." }
                    }
                    if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                    div { class: "form-actions", Button { r#type: "submit", disabled: submitting(), if submitting() { "Inviting…" } else { "Invite User" } } }
                }
            }
        }
        section { class: "panel",
            div { class: "panel-header", h2 { class: "panel-title", "Users" } }
            match users() {
                None => rsx! { LoadingTable { rows: 5 } },
                Some(Err(error)) => rsx! { ErrorState { message: safe_error_message(&error), request_id: None } },
                Some(Ok(page)) if page.items.is_empty() => rsx! { EmptyState { title: "No Users".to_string(), description: "Invite the first person into this Workspace.".to_string() } },
                Some(Ok(page)) => rsx! { div { class: "table-wrap", table { class: "data-table",
                    caption { class: "sr-only", "Workspace Users" }
                    thead { tr { th { scope: "col", "User" } th { scope: "col", "Membership" } th { scope: "col", "Status" } th { scope: "col", "Revision" } } }
                    tbody { for user in page.items { tr { key: "{user.id}",
                        td { Link { class: "entity-link", to: Route::WorkspaceUserDetail { workspace_user_id: WorkspaceUserRouteId(user.id.0.clone()) }, "{user.display_name}" } div { InlineCopy { label: "Workspace User ID".to_string(), value: user.id.0.clone(), mono: true } } }
                        td { "{user.membership_role:?}" }
                        td { StatusBadge { label: format!("{:?}", user.status), tone: if user.status == WorkspaceUserStatus::Active { "success".to_string() } else { "danger".to_string() } } }
                        td { "{user.revision}" }
                    } } }
                } } },
            }
        }
        if can_manage {
            section { class: "panel", style: "margin-top: 1rem",
                div { class: "panel-header", h2 { class: "panel-title", "Invitations" } }
                div { class: "panel-body", match invitations() {
                    None => rsx! { p { "Loading invitations…" } },
                    Some(Err(error)) => rsx! { p { class: "error-text", "{safe_error_message(&error)}" } },
                    Some(Ok(page)) if page.items.is_empty() => rsx! { p { "No invitations." } },
                    Some(Ok(page)) => rsx! { ul { for invitation in page.items { li { key: "{invitation.id}", strong { "{invitation.email}" } " — {invitation.status:?}" } } } },
                } }
            }
        }
    }
}

#[component]
pub fn WorkspaceUserDetailPage(workspace_user_id: WorkspaceUserRouteId) -> Element {
    let Some((workspace_id, can_manage)) = selected_workspace() else {
        return rsx! { EmptyState { title: "Select a workspace".to_string(), description: "Choose the User's Workspace first.".to_string() } };
    };
    let id = workspace_user_id.0.clone();
    let detail_workspace = workspace_id.clone();
    let detail_id = id.clone();
    let mut detail =
        use_server_future(move || get_workspace_user(detail_workspace.clone(), detail_id.clone()))?;
    let mut mutation_error = use_signal(|| None::<String>);
    let value = detail().and_then(Result::ok);

    rsx! {
        header { class: "page-header",
            div { Link { to: Route::WorkspaceUsers {}, "← Workspace Users" }
                h1 { class: "page-title", {value.as_ref().map(|item| item.user.display_name.as_str()).unwrap_or("Workspace User")} }
                p { class: "page-description", "Account identity, Workspace administration, Realm subjects, and Client access are separate relationships." }
            }
        }
        match detail() {
            None => rsx! { LoadingTable { rows: 6 } },
            Some(Err(error)) => rsx! { ErrorState { message: safe_error_message(&error), request_id: None } },
            Some(Ok(item)) => {
                let lifecycle_action = if item.user.status == WorkspaceUserStatus::Active { "disable" } else { "enable" };
                let lifecycle_label = if item.user.status == WorkspaceUserStatus::Active { "Disable in Workspace" } else { "Enable in Workspace" };
                rsx! { div {
                    section { class: "panel",
                        div { class: "panel-header", h2 { class: "panel-title", "Account-safe profile" } }
                        dl { class: "panel-body definition-list",
                            dt { "Account" } dd { class: "mono", "{item.account.id}" }
                            dt { "Verified email" } dd { {item.account.primary_email.clone().unwrap_or_else(|| "Unavailable".into())} }
                            dt { "Account status" } dd { "{item.account.status:?}" }
                            dt { "Workspace User" } dd { class: "mono", "{item.user.id}" }
                            dt { "Membership" } dd { "{item.user.membership_role:?}" }
                            dt { "Workspace status" } dd { "{item.user.status:?}" }
                        }
                        if can_manage { div { class: "panel-body",
                            Button { onclick: {
                                let workspace = workspace_id.clone(); let user_id = id.clone(); let action = lifecycle_action.to_string(); let revision = item.user.revision;
                                move |_| { let workspace = workspace.clone(); let user_id = user_id.clone(); let action = action.clone(); spawn(async move {
                                    match change_workspace_user_lifecycle(workspace, user_id, action, WorkspaceUserLifecycleRequest { expected_revision: revision }).await {
                                        Ok(_) => { mutation_error.set(None); detail.restart(); }
                                        Err(error) => mutation_error.set(Some(safe_error_message(&error))),
                                    }
                                }); }
                            }, "{lifecycle_label}" }
                            if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                        } }
                    }
                    section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Administration roles and grants" } } div { class: "panel-body",
                        if item.roles.is_empty() && item.grants.is_empty() { p { "No delegated administration. Workspace ownership remains separate." } }
                        for role in item.roles { p { key: "{role.id}", strong { "Role " } span { class: "mono", "{role.role_id}" } " over resource set " span { class: "mono", "{role.resource_set_id.0}" } } }
                        for grant in item.grants { p { key: "{grant.id}", strong { "Direct grant " } "{grant.permissions:?} on {grant.target:?}" } }
                    } }
                    section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Realm subjects" } } div { class: "panel-body",
                        if item.realm_subjects.is_empty() { p { "No Realm subject links." } }
                        for subject in item.realm_subjects { p { key: "{subject.subject_id}", span { class: "mono", "{subject.subject_id}" } " in " span { class: "mono", "{subject.realm_id}" } " — {subject.status:?}" } }
                    } }
                    section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Application assignments" } } div { class: "panel-body",
                        p { class: "field-help", "Client assignment permits application sign-in. It does not grant console administration." }
                        if item.client_assignments.is_empty() { p { "No Client assignments." } }
                        for assignment in item.client_assignments { p { key: "{assignment.id}", span { class: "mono", "{assignment.client_id}" } " — {assignment.status:?}" } }
                    } }
                } }
            },
        }
    }
}
