//! Workspace Group directory.
//!
//! Groups grant Client access and nothing else, so nothing here offers a role or permission
//! control. Where a Group and an administration role could be confused, the copy says which is
//! which rather than relying on placement.

use dioxus::prelude::*;
use shared::{
    AddWorkspaceGroupMemberRequest, ClientAccessPath, CollectionQuery, ConsolePermission,
    CreateClientGroupAssignmentRequest, CreateWorkspaceGroupRequest, WorkspaceGroupRevisionRequest,
    WorkspaceGroupStatus,
};

use crate::{
    api::server_functions::{
        add_workspace_group_member, change_workspace_group_lifecycle,
        create_client_group_assignment, create_workspace_group, get_workspace_group,
        list_client_access, list_workspace_groups, list_workspace_users,
        remove_workspace_group_member, revoke_client_group_assignment,
    },
    components::{
        button::Button,
        compositions::{EmptyState, ErrorState, InlineCopy, LoadingTable, StatusBadge},
    },
    routes::Route,
    state::{WorkspaceStateContext, safe_error_message},
};

fn selected_workspace() -> Option<(String, bool)> {
    let context = try_consume_context::<WorkspaceStateContext>()?;
    let value = (context.0)()?;
    let selected = value.selected_workspace?;
    let can_manage = context.permits(ConsolePermission::GroupManage, None);
    Some((selected.workspace.id.0, can_manage))
}

#[component]
pub fn WorkspaceGroupsPage() -> Element {
    let Some((workspace_id, can_manage)) = selected_workspace() else {
        return rsx! {
            EmptyState {
                title: "Select a workspace".to_string(),
                description: "Groups belong to a workspace. Choose one to continue.".to_string(),
            }
        };
    };
    let list_workspace = workspace_id.clone();
    let mut groups = use_server_future(move || list_workspace_groups(list_workspace.clone()))?;
    let mut name = use_signal(String::new);
    let mut slug = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);

    rsx! {
        div { class: "management-detail",
            header { class: "page-header",
                div {
                    h1 { class: "page-title", "Groups" }
                    p { class: "page-description",
                        "A group bundles workspace users so an application can be granted to the whole team at once. Groups grant application access only — they never confer administration."
                    }
                }
            }

            if can_manage {
                section { class: "panel",
                    div { class: "panel-header", h2 { class: "panel-title", "Create a group" } }
                    div { class: "panel-body",
                        form { onsubmit: move |event| {
                                event.prevent_default();
                                let request = CreateWorkspaceGroupRequest {
                                    name: name().trim().into(),
                                    slug: slug().trim().to_lowercase(),
                                    description: None,
                                };
                                let workspace = workspace_id.clone();
                                spawn(async move {
                                    match create_workspace_group(workspace, request).await {
                                        Ok(_) => {
                                            name.set(String::new());
                                            slug.set(String::new());
                                            error.set(None);
                                            groups.restart();
                                        }
                                        Err(failure) => error.set(Some(safe_error_message(&failure))),
                                    }
                                });
                            },
                            div { class: "form-grid",
                                div { class: "field",
                                    label { r#for: "group-name", "Name" }
                                    input { id: "group-name", value: "{name}", maxlength: 200, required: true,
                                        oninput: move |event| name.set(event.value()) }
                                }
                                div { class: "field",
                                    label { r#for: "group-slug", "Slug" }
                                    input { id: "group-slug", value: "{slug}", maxlength: 64, required: true,
                                        oninput: move |event| slug.set(event.value()) }
                                    p { class: "field-help", "Lowercase letters, digits, and hyphens. Unique within this workspace." }
                                }
                            }
                            if let Some(message) = error() {
                                p { class: "error-text", role: "alert", "{message}" }
                            }
                            div { class: "form-actions", Button { r#type: "submit", "Create group" } }
                        }
                    }
                }
            }

            section { class: "panel",
                div { class: "panel-header", h2 { class: "panel-title", "Workspace groups" } }
                div { class: "panel-body",
                    match groups() {
                        None => rsx! { LoadingTable { rows: 4 } },
                        Some(Err(failure)) => rsx! { ErrorState { message: safe_error_message(&failure) } },
                        Some(Ok(collection)) if collection.items.is_empty() => rsx! {
                            EmptyState {
                                title: "No groups yet".to_string(),
                                description: "Create a group to assign an application to several people at once.".to_string(),
                            }
                        },
                        Some(Ok(collection)) => rsx! {
                            div { class: "table-wrap",
                                table { class: "data-table",
                                    caption { class: "sr-only", "Groups in this workspace" }
                                    thead { tr {
                                        th { scope: "col", "Name" }
                                        th { scope: "col", "Slug" }
                                        th { scope: "col", "Members" }
                                        th { scope: "col", "Status" }
                                    } }
                                    tbody {
                                        for group in collection.items {
                                            tr { key: "{group.id.0}",
                                                td {
                                                    Link {
                                                        to: Route::WorkspaceGroupDetail { group_id: group.id.0.clone() },
                                                        "{group.name}"
                                                    }
                                                }
                                                td { InlineCopy { label: "group slug".to_string(), value: group.slug.clone() } }
                                                td { "{group.member_count}" }
                                                td {
                                                    StatusBadge {
                                                        label: match group.status {
                                                            WorkspaceGroupStatus::Active => "Active".to_string(),
                                                            WorkspaceGroupStatus::Disabled => "Disabled".to_string(),
                                                        },
                                                        tone: match group.status {
                                                            WorkspaceGroupStatus::Active => "success".to_string(),
                                                            WorkspaceGroupStatus::Disabled => "muted".to_string(),
                                                        },
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                    }
                }
            }
        }
    }
}

#[component]
pub fn WorkspaceGroupDetailPage(group_id: String) -> Element {
    let Some((workspace_id, can_manage)) = selected_workspace() else {
        return rsx! {
            EmptyState {
                title: "Select a workspace".to_string(),
                description: "Groups belong to a workspace. Choose one to continue.".to_string(),
            }
        };
    };
    let detail_workspace = workspace_id.clone();
    let detail_group = group_id.clone();
    let mut detail = use_server_future(move || {
        get_workspace_group(detail_workspace.clone(), detail_group.clone())
    })?;
    let user_workspace = workspace_id.clone();
    let users = use_server_future(move || {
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
    let mut error = use_signal(|| None::<String>);

    let Some(Ok(loaded)) = detail() else {
        return match detail() {
            Some(Err(failure)) => rsx! { ErrorState { message: safe_error_message(&failure) } },
            _ => rsx! { LoadingTable { rows: 3 } },
        };
    };
    let group = loaded.group.clone();
    let revision = group.revision;
    let disabled = matches!(group.status, WorkspaceGroupStatus::Disabled);
    let candidates = users()
        .and_then(Result::ok)
        .map(|page| page.items)
        .unwrap_or_default();

    rsx! {
        div { class: "management-detail",
            header { class: "page-header",
                div {
                    h1 { class: "page-title", "{group.name}" }
                    p { class: "page-description",
                        "Members of this group can sign in to every application it is assigned to. Membership grants no administration."
                    }
                }
                if can_manage {
                    div { class: "page-actions",
                        Button {
                            onclick: {
                                let workspace = workspace_id.clone();
                                let group_id = group.id.0.clone();
                                move |_| {
                                    let workspace = workspace.clone();
                                    let group_id = group_id.clone();
                                    spawn(async move {
                                        let result = change_workspace_group_lifecycle(
                                            workspace,
                                            group_id,
                                            disabled,
                                            WorkspaceGroupRevisionRequest { expected_revision: revision },
                                        ).await;
                                        match result {
                                            Ok(_) => { error.set(None); detail.restart(); }
                                            Err(failure) => error.set(Some(safe_error_message(&failure))),
                                        }
                                    });
                                }
                            },
                            if disabled { "Enable group" } else { "Disable group" }
                        }
                    }
                }
            }

            if disabled {
                p { class: "field-help", role: "status",
                    "This group is disabled. It confers no application access while disabled, and its membership is preserved."
                }
            }
            if let Some(message) = error() {
                p { class: "error-text", role: "alert", "{message}" }
            }

            section { class: "panel",
                div { class: "panel-header",
                    h2 { class: "panel-title", "Members" }
                    span { class: "field-help", "{group.member_count} in this group" }
                }
                div { class: "panel-body",
                    if can_manage {
                        form { onsubmit: {
                                let workspace = workspace_id.clone();
                                let group_id = group.id.0.clone();
                                move |event: FormEvent| {
                                    event.prevent_default();
                                    let chosen = selected_user();
                                    if chosen.is_empty() { return; }
                                    let workspace = workspace.clone();
                                    let group_id = group_id.clone();
                                    spawn(async move {
                                        let result = add_workspace_group_member(
                                            workspace,
                                            group_id,
                                            AddWorkspaceGroupMemberRequest {
                                                workspace_user_id: chosen.into(),
                                                expected_group_revision: revision,
                                            },
                                        ).await;
                                        match result {
                                            Ok(_) => { selected_user.set(String::new()); error.set(None); detail.restart(); }
                                            Err(failure) => error.set(Some(safe_error_message(&failure))),
                                        }
                                    });
                                }
                            },
                            div { class: "field",
                                label { r#for: "group-member", "Add a workspace user" }
                                select { id: "group-member", value: "{selected_user}",
                                    oninput: move |event| selected_user.set(event.value()),
                                    option { value: "", "Select a user" }
                                    for candidate in candidates {
                                        option { key: "{candidate.id.0}", value: "{candidate.id.0}", "{candidate.display_name}" }
                                    }
                                }
                            }
                            div { class: "form-actions", Button { r#type: "submit", "Add member" } }
                        }
                    }
                    if loaded.members.is_empty() {
                        EmptyState {
                            title: "No members".to_string(),
                            description: "Add workspace users to grant them every application this group is assigned to.".to_string(),
                        }
                    } else {
                        div { class: "table-wrap",
                            table { class: "data-table",
                                caption { class: "sr-only", "Members of this group" }
                                thead { tr {
                                    th { scope: "col", "User" }
                                    th { scope: "col", "Added" }
                                    if can_manage { th { scope: "col", "Actions" } }
                                } }
                                tbody {
                                    for member in loaded.members.clone() {
                                        tr { key: "{member.id.0}",
                                            td { "{member.display_name}" }
                                            td { "{member.created_at}" }
                                            if can_manage {
                                                td {
                                                    Button {
                                                        onclick: {
                                                            let workspace = workspace_id.clone();
                                                            let group_id = group.id.0.clone();
                                                            let user_id = member.workspace_user_id.0.clone();
                                                            move |_| {
                                                                let workspace = workspace.clone();
                                                                let group_id = group_id.clone();
                                                                let user_id = user_id.clone();
                                                                spawn(async move {
                                                                    let result = remove_workspace_group_member(workspace, group_id, user_id).await;
                                                                    match result {
                                                                        Ok(()) => { error.set(None); detail.restart(); }
                                                                        Err(failure) => error.set(Some(safe_error_message(&failure))),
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
                }
            }

            section { class: "panel",
                div { class: "panel-header", h2 { class: "panel-title", "Applications this group grants" } }
                div { class: "panel-body",
                    if loaded.client_assignments.is_empty() {
                        EmptyState {
                            title: "No applications assigned".to_string(),
                            description: "Assign this group to an application from that application's page.".to_string(),
                        }
                    } else {
                        div { class: "table-wrap",
                            table { class: "data-table",
                                caption { class: "sr-only", "Applications this group grants access to" }
                                thead { tr {
                                    th { scope: "col", "Client" }
                                    th { scope: "col", "Realm" }
                                } }
                                tbody {
                                    for assignment in loaded.client_assignments.clone() {
                                        tr { key: "{assignment.id.0}",
                                            td { InlineCopy { label: "client id".to_string(), value: assignment.client_id.clone() } }
                                            td { InlineCopy { label: "realm id".to_string(), value: assignment.realm_id.clone() } }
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

/// Everyone who can reach this Client, and how. A User holding both a direct assignment and
/// group-derived access appears once per path, because revoking one leaves the other standing.
#[component]
pub fn ClientAccessPanel(workspace_id: String, client_id: String, can_manage: bool) -> Element {
    let access_workspace = workspace_id.clone();
    let access_client = client_id.clone();
    let mut access = use_server_future(move || {
        list_client_access(access_workspace.clone(), access_client.clone())
    })?;
    let group_workspace = workspace_id.clone();
    let groups = use_server_future(move || list_workspace_groups(group_workspace.clone()))?;
    let mut selected_group = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let available = groups()
        .and_then(Result::ok)
        .map(|collection| collection.items)
        .unwrap_or_default();

    rsx! {
        section { class: "panel",
            div { class: "panel-header", h2 { class: "panel-title", "Who can sign in" } }
            div { class: "panel-body",
                p { class: "field-help",
                    "Access is held directly or through a group. Removing a direct assignment does not remove access a group still grants."
                }
                if can_manage {
                    form { onsubmit: {
                            let workspace = workspace_id.clone();
                            let client = client_id.clone();
                            let available = available.clone();
                            move |event: FormEvent| {
                                event.prevent_default();
                                let chosen = selected_group();
                                let Some(group) = available.iter().find(|group| group.id.0 == chosen) else { return; };
                                let request = CreateClientGroupAssignmentRequest {
                                    group_id: group.id.clone(),
                                    expected_group_revision: group.revision,
                                    metadata: None,
                                };
                                let workspace = workspace.clone();
                                let client = client.clone();
                                spawn(async move {
                                    match create_client_group_assignment(workspace, client, request).await {
                                        Ok(_) => { selected_group.set(String::new()); error.set(None); access.restart(); }
                                        Err(failure) => error.set(Some(safe_error_message(&failure))),
                                    }
                                });
                            }
                        },
                        div { class: "field",
                            label { r#for: "assign-group", "Grant to a group" }
                            select { id: "assign-group", value: "{selected_group}",
                                oninput: move |event| selected_group.set(event.value()),
                                option { value: "", "Select a group" }
                                for group in available.clone() {
                                    option { key: "{group.id.0}", value: "{group.id.0}", "{group.name}" }
                                }
                            }
                            p { class: "field-help", "Everyone in the group gains access. This grants no administration." }
                        }
                        div { class: "form-actions", Button { r#type: "submit", "Assign group" } }
                    }
                }
                if let Some(message) = error() {
                    p { class: "error-text", role: "alert", "{message}" }
                }
                match access() {
                    None => rsx! { LoadingTable { rows: 3 } },
                    Some(Err(failure)) => rsx! { ErrorState { message: safe_error_message(&failure) } },
                    Some(Ok(entries)) if entries.is_empty() => rsx! {
                        EmptyState {
                            title: "Nobody can sign in yet".to_string(),
                            description: "Assign a user directly, or assign a group to grant a whole team.".to_string(),
                        }
                    },
                    Some(Ok(entries)) => rsx! {
                        div { class: "table-wrap",
                            table { class: "data-table",
                                caption { class: "sr-only", "Everyone who can sign in to this client, and how" }
                                thead { tr {
                                    th { scope: "col", "User" }
                                    th { scope: "col", "How access is held" }
                                    th { scope: "col", "To remove" }
                                } }
                                tbody {
                                    for entry in entries {
                                        tr { key: "{entry.assignment_id}",
                                            td { "{entry.display_name}" }
                                            td {
                                                match &entry.path {
                                                    ClientAccessPath::Direct => rsx! {
                                                        StatusBadge { label: "Direct".to_string(), tone: "info".to_string() }
                                                    },
                                                    ClientAccessPath::Group { group_id, group_name } => rsx! {
                                                        StatusBadge { label: "Inherited".to_string(), tone: "muted".to_string() }
                                                        Link {
                                                            to: Route::WorkspaceGroupDetail { group_id: group_id.0.clone() },
                                                            " {group_name}"
                                                        }
                                                    },
                                                }
                                            }
                                            td {
                                                match &entry.path {
                                                    ClientAccessPath::Direct => rsx! {
                                                        span { class: "field-help", "Revoke this user's assignment" }
                                                    },
                                                    ClientAccessPath::Group { group_name, .. } => rsx! {
                                                        span { class: "field-help", "Remove them from {group_name}, or revoke the group's assignment" }
                                                    },
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }
}

/// Revoking a Group's assignment to a Client, used from the Client page.
#[allow(dead_code)]
pub async fn revoke_group_from_client(
    workspace_id: String,
    client_id: String,
    assignment_id: String,
    expected_revision: i64,
) -> Result<(), String> {
    revoke_client_group_assignment(
        workspace_id,
        client_id,
        assignment_id,
        WorkspaceGroupRevisionRequest { expected_revision },
    )
    .await
    .map(|_| ())
    .map_err(|failure| safe_error_message(&failure))
}
