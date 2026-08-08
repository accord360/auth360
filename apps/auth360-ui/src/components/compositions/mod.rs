use dioxus::prelude::*;

use crate::components::alert_dialog::{
    AlertDialog, AlertDialogAction, AlertDialogActions, AlertDialogCancel, AlertDialogDescription,
    AlertDialogTitle,
};
use crate::components::button::Button;

#[component]
pub fn StatusBadge(label: String, #[props(default)] tone: String) -> Element {
    rsx! {
        span { class: "status", "data-tone": tone, "{label}" }
    }
}

#[component]
pub fn EmptyState(title: String, description: String, children: Element) -> Element {
    rsx! {
        section { class: "state",
            div { class: "state-content",
                h2 { "{title}" }
                p { "{description}" }
                div { class: "state-actions", {children} }
            }
        }
    }
}

#[component]
pub fn ErrorState(message: String, request_id: Option<String>) -> Element {
    rsx! {
        section { class: "state", role: "alert",
            div { class: "state-content",
                h2 { "Request failed" }
                p { "{message}" }
                if let Some(request_id) = request_id {
                    p { class: "mono", "Request {request_id}" }
                }
            }
        }
    }
}

#[component]
pub fn UnavailableState(capability: String) -> Element {
    rsx! {
        section { class: "state unavailable",
            div { class: "state-content",
                h2 { "Capability unavailable" }
                p { "{capability} is not implemented by this Auth360 deployment." }
            }
        }
    }
}

#[component]
pub fn LoadingTable(rows: usize) -> Element {
    rsx! {
        div { aria_label: "Loading", aria_live: "polite",
            for index in 0..rows {
                div { key: "{index}", class: "skeleton-row" }
            }
        }
    }
}

#[component]
pub fn CollectionPager(
    label: String,
    has_previous: bool,
    next_cursor: Option<String>,
    on_previous: EventHandler<MouseEvent>,
    on_next: EventHandler<String>,
) -> Element {
    rsx! {
        nav { class: "pagination", aria_label: label,
            span { "Bounded server-backed results" }
            div { class: "pagination-actions",
                Button { disabled: !has_previous, onclick: move |event| on_previous.call(event), "Previous" }
                if let Some(cursor) = next_cursor {
                    Button { onclick: move |_| on_next.call(cursor.clone()), "Next" }
                }
            }
        }
    }
}

#[component]
pub fn CopyField(label: String, value: String) -> Element {
    rsx! {
        label { class: "field",
            span { "{label}" }
            div { class: "copy-field",
                input { class: "text-input mono copy-value", value, readonly: true }
            }
            span { class: "field-help", "Select the exact value and copy it. Auth360 never normalizes identifiers or redirect URIs." }
        }
    }
}

#[component]
pub fn JsonInspector(
    value: String,
    #[props(default = "Structured JSON".to_string())] label: String,
) -> Element {
    rsx! { section { aria_label: label, pre { class: "json-inspector", "{value}" } } }
}

#[component]
pub fn CodeSnippet(code: String, language: String) -> Element {
    rsx! { div { class: "code-snippet", "data-language": language, pre { code { "{code}" } } } }
}

#[component]
pub fn DestructiveActionDialog(
    open: bool,
    on_open_change: EventHandler<bool>,
    title: String,
    realm: String,
    environment: String,
    target_id: String,
    consequence: String,
    confirm_label: String,
    on_confirm: EventHandler<MouseEvent>,
) -> Element {
    rsx! {
        AlertDialog { open, on_open_change: move |value| on_open_change.call(value),
            AlertDialogTitle { "{title}" }
            AlertDialogDescription {
                "Realm {realm} ({environment}). Target {target_id}. {consequence}"
            }
            AlertDialogActions {
                AlertDialogCancel { "Cancel" }
                AlertDialogAction { on_click: move |event| on_confirm.call(event), "{confirm_label}" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CopyField;
    use dioxus::prelude::*;

    #[test]
    fn copy_field_preserves_exact_read_only_value() {
        let mut dom = VirtualDom::new(
            || rsx! { CopyField { label: "Issuer".to_string(), value: "https://auth.example/Realm/".to_string() } },
        );
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("https://auth.example/Realm/"));
        assert!(html.contains("readonly"));
    }
}
