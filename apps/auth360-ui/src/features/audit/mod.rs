//! Audit-log presentation backed by the immutable management query API.

use dioxus::prelude::*;
use shared::AuditEventQuery;

use crate::{
    api::server_functions::list_audit_events,
    components::{
        button::Button,
        compositions::{EmptyState, ErrorState, LoadingTable, StatusBadge},
    },
    routes::RealmId,
};

#[component]
pub fn AuditPage(realm_id: RealmId) -> Element {
    let id = realm_id.0.clone();
    let mut event_type = use_signal(String::new);
    let mut outcome = use_signal(String::new);
    let mut cursor = use_signal(|| None::<String>);
    let mut cursor_history = use_signal(Vec::<Option<String>>::new);
    let mut events = use_server_future(move || {
        let event_type = event_type();
        let outcome = outcome();
        list_audit_events(
            id.clone(),
            AuditEventQuery {
                limit: Some(50),
                cursor: cursor(),
                event_type: if event_type.is_empty() {
                    None
                } else {
                    Some(event_type)
                },
                outcome: if outcome.is_empty() {
                    None
                } else {
                    Some(outcome)
                },
                ..Default::default()
            },
        )
    })?;
    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "Audit Log" } p { class: "page-description", "Append-only security events from the current kernel schema, newest first. Unsupported actor and decision fields are not fabricated." } } }
        form { class: "toolbar", onsubmit: move |event| { event.prevent_default(); cursor.set(None); cursor_history.set(Vec::new()); events.restart(); },
            div { class: "filters",
                input { class: "text-input", placeholder: "Exact event type", value: event_type, oninput: move |event| event_type.set(event.value()) }
                select { class: "select-input", value: outcome, onchange: move |event| outcome.set(event.value()), option { value: "", "All outcomes" } option { value: "success", "Success" } option { value: "failure", "Failure" } option { value: "deny", "Deny" } }
            }
            Button { r#type: "submit", "Apply filters" }
        }
        section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Security events" } }
            match events() {
                None => rsx! { LoadingTable { rows: 7 } },
                Some(Err(error)) => rsx! { ErrorState { message: error.to_string(), request_id: None } },
                Some(Ok(page)) if page.items.is_empty() => rsx! { EmptyState { title: "No audit events".to_string(), description: "Security mutations in this realm will appear here.".to_string() } },
                Some(Ok(page)) => { let next_cursor = page.next_cursor.clone(); rsx! { div { class: "table-wrap", table { class: "data-table",
                    thead { tr { th { "Time" } th { "Event" } th { "Object" } th { "Outcome" } th { "Request" } th { "Details" } } }
                    tbody { for event in page.items { tr { key: "{event.id}",
                        td { "{event.occurred_at}" }
                        td { strong { "{event.event_type}" } div { class: "mono", "{event.id}" } }
                        td { "{event.object_type}" div { class: "mono", "{event.object_id}" } }
                        td { StatusBadge { label: event.outcome.clone(), tone: if event.outcome == "success" { "success".to_string() } else { "danger".to_string() } } }
                        td { class: "mono", if let Some(request_id) = event.request_id { "{request_id}" } else { "—" } }
                        td { details { summary { "Structured" } pre { class: "json-inspector", {serde_json::to_string_pretty(&event.metadata).unwrap_or_default()} } } }
                    } } }
                } }
                    div { class: "pagination", span { "Cursor-paginated, 50 events per page" } div { class: "pagination-actions",
                        Button { disabled: cursor_history().is_empty(), onclick: move |_| { if let Some(previous) = cursor_history.write().pop() { cursor.set(previous); events.restart(); } }, "Previous" }
                        if let Some(next) = next_cursor { Button { onclick: move |_| { cursor_history.write().push(cursor()); cursor.set(Some(next.clone())); events.restart(); }, "Next" } }
                    } }
                } },
            }
        }
    }
}
