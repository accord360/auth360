use dioxus::prelude::*;
use shared::{ConsolePermission, ManagementGrantStatus, PutManagementAccessGrantRequest};

use crate::api::server_functions::{
    create_client_access_grant, create_realm_access_grant, list_client_access_grants,
    list_realm_access_grants, resend_client_access_invitation, resend_realm_access_invitation,
    revoke_client_access_grant, revoke_realm_access_grant,
};

#[component]
pub fn AccessPanel(realm_id: String, client_id: Option<String>) -> Element {
    let list_realm = realm_id.clone();
    let list_client = client_id.clone();
    let mut grants = use_server_future(move || {
        let realm_id = list_realm.clone();
        let client_id = list_client.clone();
        async move {
            if let Some(client_id) = client_id {
                list_client_access_grants(realm_id, client_id).await
            } else {
                list_realm_access_grants(realm_id).await
            }
        }
    })?;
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
                p { class: "field-help", "Share with an exact verified email. Unknown addresses receive a signup invitation; verified operators receive access immediately." }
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
                    let request = PutManagementAccessGrantRequest { email: email().trim().into(), permissions };
                    let realm = realm_id.clone();
                    let client = client_id.clone();
                    spawn(async move {
                        let result = if let Some(client) = client { create_client_access_grant(realm, client, request).await } else { create_realm_access_grant(realm, request).await };
                        match result {
                            Ok(_) => { email.set(String::new()); error.set(None); grants.restart(); }
                            Err(value) => error.set(Some(crate::state::safe_error_message(&value))),
                        }
                    });
                },
                    div { class: "form-grid",
                        label { class: "field full", span { "Email" } input { class: "text-input", r#type: "email", required: true, maxlength: 320, value: email, oninput: move |event| email.set(event.value()) } }
                        label { class: "field", input { r#type: "checkbox", checked: read, onchange: move |event| read.set(event.checked()) } " Read" }
                        label { class: "field", input { r#type: "checkbox", checked: manage, onchange: move |event| { manage.set(event.checked()); if event.checked() { read.set(true); } } } " Manage" }
                        if client_id.is_none() {
                            label { class: "field", input { r#type: "checkbox", checked: client_read, onchange: move |event| client_read.set(event.checked()) } " Client read" }
                            label { class: "field", input { r#type: "checkbox", checked: client_manage, onchange: move |event| { client_manage.set(event.checked()); if event.checked() { client_read.set(true); } } } " Client manage" }
                            label { class: "field", input { r#type: "checkbox", checked: resource_read, onchange: move |event| resource_read.set(event.checked()) } " Resource read" }
                            label { class: "field", input { r#type: "checkbox", checked: resource_manage, onchange: move |event| { resource_manage.set(event.checked()); if event.checked() { resource_read.set(true); } } } " Resource manage" }
                        }
                    }
                    if let Some(value) = error() { p { class: "error-text", role: "alert", "{value}" } }
                    div { class: "form-actions", button { class: "landing-button landing-button-primary", r#type: "submit", "Invite or update" } }
                }
                match grants() {
                    Some(Ok(values)) if values.is_empty() => rsx! { p { class: "field-help", "No shared access." } },
                    Some(Ok(values)) => rsx! { div { class: "table-wrap", table { class: "data-table", thead { tr { th { "Email" } th { "Status" } th { "Permissions" } th { "Actions" } } } tbody {
                        for grant in values { tr { key: "{grant.id}", td { "{grant.email}" } td { "{grant.status:?}" } td { {grant.permissions.iter().map(|permission| permission.code()).collect::<Vec<_>>().join(", ")} } td {
                            if grant.status == ManagementGrantStatus::Pending { button { class: "button", onclick: { let realm=realm_id.clone(); let client=client_id.clone(); let id=grant.id.clone(); move |_| { let realm=realm.clone(); let client=client.clone(); let id=id.clone(); spawn(async move { let _ = if let Some(client)=client { resend_client_access_invitation(realm,client,id).await } else { resend_realm_access_invitation(realm,id).await }; grants.restart(); }); } }, "Resend" } }
                            button { class: "button", onclick: { let realm=realm_id.clone(); let client=client_id.clone(); let id=grant.id.clone(); move |_| { let realm=realm.clone(); let client=client.clone(); let id=id.clone(); spawn(async move { let _ = if let Some(client)=client { revoke_client_access_grant(realm,client,id).await } else { revoke_realm_access_grant(realm,id).await }; grants.restart(); }); } }, "Revoke" }
                        } } }
                    } } } },
                    Some(Err(value)) => rsx! { p { class: "error-text", "{value}" } },
                    None => rsx! { p { class: "field-help", "Loading access…" } },
                }
            }
        }
    }
}
