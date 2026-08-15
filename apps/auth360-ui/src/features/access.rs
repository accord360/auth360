use dioxus::prelude::*;
use shared::{
    ConsolePermission, CreateWorkspaceInvitationRequest, InvitationManagementGrant,
    ManagementTarget, WorkspaceMembershipRole,
};

use crate::api::server_functions::{create_workspace_invitation, list_workspace_invitations};

#[component]
pub fn AccessPanel(workspace_id: String, realm_id: String, client_id: Option<String>) -> Element {
    let invitation_workspace = workspace_id.clone();
    let mut invitations =
        use_server_future(move || list_workspace_invitations(invitation_workspace.clone()))?;
    let mut email = use_signal(String::new);
    let mut read = use_signal(|| true);
    let mut manage = use_signal(|| false);
    let mut client_read = use_signal(|| false);
    let mut client_manage = use_signal(|| false);
    let mut resource_read = use_signal(|| false);
    let mut resource_manage = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let title = if client_id.is_some() {
        "Client access"
    } else {
        "Realm access"
    };
    rsx! {
        section { class: "panel",
            div { class: "panel-header", h2 { class: "panel-title", "{title}" } }
            div { class: "panel-body",
                p { class: "field-help", "Share with an exact verified email. Unknown addresses receive a signup invitation; verified Accounts receive access immediately." }
                form { onsubmit: move |event| {
                    event.prevent_default();
                    let mut permissions = Vec::new();
                    if client_id.is_some() {
                        if read() || manage() { permissions.push(ConsolePermission::ClientRead); }
                        if manage() { permissions.push(ConsolePermission::ClientManage); }
                    } else {
                        if read() || manage() { permissions.push(ConsolePermission::RealmRead); }
                        if manage() { permissions.push(ConsolePermission::RealmManage); }
                        if client_read() || client_manage() { permissions.push(ConsolePermission::ClientRead); }
                        if client_manage() { permissions.push(ConsolePermission::ClientManage); }
                        if resource_read() || resource_manage() { permissions.push(ConsolePermission::ResourceRead); }
                        if resource_manage() { permissions.push(ConsolePermission::ResourceManage); }
                    }
                    let target = invitation_target(&realm_id, client_id.as_deref());
                    let request = CreateWorkspaceInvitationRequest {
                        email: email().trim().into(),
                        intended_membership_role: WorkspaceMembershipRole::Member,
                        role_ids: Vec::new(),
                        grants: vec![InvitationManagementGrant { target, permissions }],
                    };
                    let workspace = workspace_id.clone();
                    spawn(async move {
                        let result = create_workspace_invitation(workspace, request).await;
                        match result {
                            Ok(_) => { email.set(String::new()); error.set(None); invitations.restart(); }
                            Err(value) => error.set(Some(crate::state::safe_error_message(&value))),
                        }
                    });
                },
                    div { class: "form-grid",
                        label { class: "field full", span { "Email" } input { class: "text-input", r#type: "email", required: true, maxlength: 320, value: email, oninput: move |event| email.set(event.value()) } }
                        fieldset { class: "permission-fieldset full",
                            legend { "Permissions" }
                            div { class: "permission-grid",
                                div { class: "permission-group",
                                    span { class: "permission-group-title", if client_id.is_some() { "Client" } else { "Realm" } }
                                    label { class: "checkbox-field", input { r#type: "checkbox", checked: read, onchange: move |event| read.set(event.checked()) } span { "Read" } }
                                    label { class: "checkbox-field", input { r#type: "checkbox", checked: manage, onchange: move |event| { manage.set(event.checked()); if event.checked() { read.set(true); } } } span { "Manage" } }
                                }
                                if client_id.is_none() {
                                    div { class: "permission-group",
                                        span { class: "permission-group-title", "Clients" }
                                        label { class: "checkbox-field", input { r#type: "checkbox", checked: client_read, onchange: move |event| client_read.set(event.checked()) } span { "Read" } }
                                        label { class: "checkbox-field", input { r#type: "checkbox", checked: client_manage, onchange: move |event| { client_manage.set(event.checked()); if event.checked() { client_read.set(true); } } } span { "Manage" } }
                                    }
                                    div { class: "permission-group",
                                        span { class: "permission-group-title", "Resources" }
                                        label { class: "checkbox-field", input { r#type: "checkbox", checked: resource_read, onchange: move |event| resource_read.set(event.checked()) } span { "Read" } }
                                        label { class: "checkbox-field", input { r#type: "checkbox", checked: resource_manage, onchange: move |event| { resource_manage.set(event.checked()); if event.checked() { resource_read.set(true); } } } span { "Manage" } }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(value) = error() { p { class: "error-text", role: "alert", "{value}" } }
                    div { class: "form-actions", button { class: "landing-button landing-button-primary", r#type: "submit", "Invite with access" } }
                }
                match invitations() {
                    Some(Ok(page)) => {
                        let target = invitation_target(&realm_id, client_id.as_deref());
                        let matching = page.items.into_iter().filter(|invitation| invitation.grants.iter().any(|grant| grant.target == target)).collect::<Vec<_>>();
                        if matching.is_empty() {
                            rsx! { p { class: "field-help", "No shared access." } }
                        } else {
                            rsx! { div { class: "table-wrap", table { class: "data-table",
                                caption { class: "sr-only", "Realm access invitations" }
                                thead { tr { th { scope: "col", "Email" } th { scope: "col", "Status" } th { scope: "col", "Permissions" } } }
                                tbody { for invitation in matching { tr { key: "{invitation.id}",
                                    td { "{invitation.email}" }
                                    td { "{invitation.status:?}" }
                                    td { {invitation.grants.iter().filter(|grant| grant.target == target).flat_map(|grant| grant.permissions.iter()).map(|permission| permission.canonical_code()).collect::<Vec<_>>().join(", ")} }
                                } } }
                            } } }
                        }
                    },
                    Some(Err(value)) => rsx! { p { class: "error-text", "{value}" } },
                    None => rsx! { p { class: "field-help", "Loading access…" } },
                }
            }
        }
    }
}

fn invitation_target(realm_id: &str, client_id: Option<&str>) -> ManagementTarget {
    match client_id {
        Some(client_id) => ManagementTarget::Client {
            realm_id: realm_id.to_string(),
            client_id: client_id.to_string(),
        },
        None => ManagementTarget::Realm {
            realm_id: realm_id.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use shared::ManagementTarget;

    use super::invitation_target;

    #[test]
    fn invitation_target_preserves_the_selected_realm_and_client() {
        assert_eq!(
            invitation_target("rlm_selected", None),
            ManagementTarget::Realm {
                realm_id: "rlm_selected".into(),
            }
        );
        assert_eq!(
            invitation_target("rlm_selected", Some("cli_selected")),
            ManagementTarget::Client {
                realm_id: "rlm_selected".into(),
                client_id: "cli_selected".into(),
            }
        );
    }

    #[test]
    fn access_panel_uses_workspace_invitations_and_aligned_permission_groups() {
        let source = include_str!("access.rs");
        let css = include_str!("../../assets/main.css");

        assert!(source.contains("create_workspace_invitation"));
        assert!(source.contains("list_workspace_invitations"));
        assert!(!source.contains(concat!("PutManagement", "AccessGrantRequest")));
        assert!(source.contains("permission-fieldset"));
        assert!(source.contains("permission-grid"));
        assert!(css.contains(".permission-group"));
        assert!(css.contains(".checkbox-field"));
    }
}
