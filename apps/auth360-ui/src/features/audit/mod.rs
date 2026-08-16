//! Audit-log presentation backed by the immutable management query API.

use dioxus::prelude::*;
use shared::{AuditEventQuery, AuditEventRecord};

use crate::{
    api::server_functions::{get_audit_event, list_audit_events},
    components::{
        button::Button,
        compositions::{
            CollectionPager, CopyField, EmptyState, ErrorState, InlineCopy, JsonInspector,
            LoadingTable, StatusBadge,
        },
    },
    routes::{AuditEventId, AuditRouteQuery, RealmId, Route},
};

#[component]
pub fn AuditPage(realm_id: RealmId, query: AuditRouteQuery) -> Element {
    let id = realm_id.0.clone();
    let request_query = query.clone();
    let mut event_type = use_signal({
        let value = query.event_type.clone();
        move || value
    });
    let mut object_type = use_signal({
        let value = query.object_type.clone();
        move || value
    });
    let mut object_id = use_signal({
        let value = query.object_id.clone();
        move || value
    });
    let mut outcome = use_signal({
        let value = query.outcome.clone();
        move || value
    });
    let mut request_id = use_signal({
        let value = query.request_id.clone();
        move || value
    });
    let mut trace_id = use_signal({
        let value = query.trace_id.clone();
        move || value
    });
    let mut from = use_signal({
        let value = query.from.clone();
        move || value
    });
    let mut until = use_signal({
        let value = query.until.clone();
        move || value
    });
    let navigator = use_navigator();
    let events = use_server_future(move || {
        list_audit_events(
            id.clone(),
            AuditEventQuery {
                limit: Some(50),
                cursor: request_query.cursor.clone(),
                event_type: optional(&request_query.event_type),
                object_type: optional(&request_query.object_type),
                object_id: optional(&request_query.object_id),
                outcome: optional(&request_query.outcome),
                request_id: optional(&request_query.request_id),
                trace_id: optional(&request_query.trace_id),
                from: optional(&request_query.from),
                until: optional(&request_query.until),
            },
        )
    })?;

    rsx! {
        header { class: "page-header", div { h1 { class: "page-title", "Audit Log" } p { class: "page-description", "Append-only security evidence, newest first. Every offered filter maps to a stored current-kernel field." } } }
        form { class: "toolbar audit-filters", onsubmit: { let realm_id = realm_id.clone(); move |event| { event.prevent_default(); navigator.replace(Route::Audit { realm_id: realm_id.clone(), query: AuditRouteQuery {
            event_type: event_type().trim().into(), object_type: object_type().trim().into(), object_id: object_id().trim().into(), outcome: outcome(), request_id: request_id().trim().into(), trace_id: trace_id().trim().into(), from: from().trim().into(), until: until().trim().into(), cursor: None,
        } }); } },
            div { class: "filters",
                input { class: "text-input", aria_label: "Event type", placeholder: "Exact event type", value: event_type, oninput: move |event| event_type.set(event.value()) }
                input { class: "text-input", aria_label: "Object type", placeholder: "Object type", value: object_type, oninput: move |event| object_type.set(event.value()) }
                input { class: "text-input mono", aria_label: "Object identifier", placeholder: "Object ID", value: object_id, oninput: move |event| object_id.set(event.value()) }
                select { class: "select-input", aria_label: "Outcome", value: outcome, onchange: move |event| outcome.set(event.value()), option { value: "", "All outcomes" } option { value: "success", "Success" } option { value: "failure", "Failure" } option { value: "deny", "Deny" } }
                input { class: "text-input mono", aria_label: "Request identifier", placeholder: "Request ID", value: request_id, oninput: move |event| request_id.set(event.value()) }
                input { class: "text-input mono", aria_label: "Trace identifier", placeholder: "Trace ID", value: trace_id, oninput: move |event| trace_id.set(event.value()) }
                input { class: "text-input", aria_label: "From timestamp", placeholder: "From (RFC 3339)", value: from, oninput: move |event| from.set(event.value()) }
                input { class: "text-input", aria_label: "Until timestamp", placeholder: "Until (RFC 3339)", value: until, oninput: move |event| until.set(event.value()) }
            }
            Button { r#type: "submit", "Apply filters" }
        }
        section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Security events" } }
            match events() {
                None => rsx! { LoadingTable { rows: 7 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(page)) if page.items.is_empty() => rsx! { EmptyState { title: "No audit events".to_string(), description: "No immutable events match these filters.".to_string() } },
                Some(Ok(page)) => { let next_cursor = page.next_cursor.clone(); rsx! { div { class: "table-wrap", table { class: "data-table",
                    caption { class: "sr-only", "Immutable Auth360 security events" }
                    thead { tr { th { scope: "col", "Time" } th { scope: "col", "Event" } th { scope: "col", "Object" } th { scope: "col", "Outcome" } th { scope: "col", "Request" } } }
                    tbody { for event in page.items { tr { key: "{event.id}",
                        td { "{event.occurred_at}" }
                        td { Link { class: "entity-link", to: Route::AuditDetail { realm_id: realm_id.clone(), audit_event_id: AuditEventId(event.id.clone()) }, "{audit_summary(&event)}" } div { InlineCopy { label: "Audit event ID".to_string(), value: event.id.clone(), mono: true } } }
                        td { "{event.object_type}" div { InlineCopy { label: "Audit object ID".to_string(), value: event.object_id.clone(), mono: true } } }
                        td { StatusBadge { label: event.outcome.clone(), tone: outcome_tone(&event.outcome).to_string() } }
                        td { if let Some(request_id) = event.request_id { InlineCopy { label: "Request ID".to_string(), value: request_id, mono: true } } else { "—" } }
                    } } }
                } }
                    CollectionPager { label: "Audit event pages".to_string(), has_previous: query.cursor.is_some(), next_cursor, on_previous: move |_| { navigator.go_back(); }, on_next: { let realm_id = realm_id.clone(); let base_query = query.clone(); move |next: String| { let mut next_query = base_query.clone(); next_query.cursor = Some(next); navigator.push(Route::Audit { realm_id: realm_id.clone(), query: next_query }); } } }
                } },
            }
        }
    }
}

#[component]
pub fn AuditDetailPage(realm_id: RealmId, audit_event_id: AuditEventId) -> Element {
    let realm = realm_id.0.clone();
    let event_id = audit_event_id.0.clone();
    let event = use_server_future(move || get_audit_event(realm.clone(), event_id.clone()))?;
    match event() {
        None => rsx! { LoadingTable { rows: 7 } },
        Some(Err(error)) => {
            rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }
        }
        Some(Ok(event)) => {
            let raw = serde_json::to_string_pretty(&event).unwrap_or_else(|_| "{}".into());
            rsx! {
                header { class: "page-header", div { h1 { class: "page-title", "Audit event" } p { class: "page-description", "{audit_summary(&event)}" } } StatusBadge { label: event.outcome.clone(), tone: outcome_tone(&event.outcome).to_string() } }
                section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Immutable evidence" } } div { class: "panel-body", dl { class: "definition-list",
                    dt { "Event type" } dd { class: "mono", "{event.event_type}" }
                    dt { "Occurred" } dd { "{event.occurred_at}" }
                    dt { "Object" } dd { "{event.object_type} " InlineCopy { label: "Audit object ID".to_string(), value: event.object_id.clone(), mono: true } }
                    dt { "Realm" } dd { InlineCopy { label: "Realm ID".to_string(), value: event.realm_id.clone(), mono: true } }
                }
                if let Some(request) = event.request_id.clone() { CopyField { label: "Request ID".to_string(), value: request } }
                if let Some(trace) = event.trace_id.clone() { CopyField { label: "Trace ID".to_string(), value: trace } }
                } }
                section { class: "panel", style: "margin-top: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Safe raw JSON" } } div { class: "panel-body", JsonInspector { value: raw } } }
            }
        }
    }
}

fn optional(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}

fn outcome_tone(outcome: &str) -> &'static str {
    match outcome {
        "success" => "success",
        "deny" => "warning",
        _ => "danger",
    }
}

fn audit_summary(event: &AuditEventRecord) -> String {
    let action = match event.event_type.as_str() {
        "realm.created" => "Realm created",
        "realm.updated" => "Realm configuration updated",
        "client.created" => "OAuth Client registered",
        "client.updated" => "OAuth Client updated",
        "client.redirect_uri.added" => "Exact redirect URI added",
        "client.redirect_uri.removed" => "Exact redirect URI removed",
        "client.credential.created" => "Client credential created",
        "client.credential.revoked" => "Client credential revoked",
        "client.scope.allowed" => "Client scope allowed",
        "client.scope.removed" => "Client scope removed",
        "resource_server.created" => "Resource Server created",
        "resource_server.updated" => "Resource Server updated",
        "scope.created" => "Scope created",
        "signing_key.generated" => "Signing key generated",
        "signing_key.activated" => "Signing key activated",
        "signing_key.retired" => "Signing key retired",
        _ => return format!("{} on {}", event.event_type, event.object_type),
    };
    format!("{action}: {}", event.object_id)
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use shared::AuditEventRecord;

    use super::audit_summary;

    fn event(event_type: &str) -> AuditEventRecord {
        AuditEventRecord {
            id: "aev_1".into(),
            realm_id: "rlm_1".into(),
            event_type: event_type.into(),
            object_type: "client".into(),
            object_id: "cli_1".into(),
            outcome: "success".into(),
            request_id: None,
            trace_id: None,
            actor_account_id: None,
            actor_workspace_user_id: None,
            actor_realm_subject_id: None,
            actor_client_id: None,
            correlation_id: None,
            metadata: json!({}),
            occurred_at: "now".into(),
        }
    }

    #[test]
    fn audit_explanations_are_deterministic_and_unknown_events_are_neutral() {
        assert_eq!(
            audit_summary(&event("client.created")),
            "OAuth Client registered: cli_1"
        );
        assert_eq!(
            audit_summary(&event("future.event")),
            "future.event on client"
        );
    }
}
