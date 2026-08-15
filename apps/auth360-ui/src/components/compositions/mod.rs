use dioxus::prelude::*;
use dioxus_icons::lucide::{ClipboardCheck, ClipboardCopy};

use crate::components::alert_dialog::{
    AlertDialog, AlertDialogAction, AlertDialogActions, AlertDialogCancel, AlertDialogDescription,
    AlertDialogTitle,
};
use crate::components::button::{Button, ButtonSize, ButtonVariant};

const CLIPBOARD_SCRIPT: &str = r#"
const value = await dioxus.recv();
await navigator.clipboard.writeText(value);
return true;
"#;

async fn copy_exact_text(value: String) -> bool {
    let evaluator = document::eval(CLIPBOARD_SCRIPT);
    if evaluator.send(value).is_err() {
        return false;
    }
    evaluator.join::<bool>().await.unwrap_or(false)
}

#[component]
pub fn ProductMark(#[props(default = "brand-mark".to_string())] class: String) -> Element {
    rsx! {
        img {
            class,
            src: asset!("/assets/lock.png"),
            alt: "",
            aria_hidden: "true",
        }
    }
}

#[component]
pub fn CopyControl(label: String, value: String) -> Element {
    let mut result = use_signal(|| None::<bool>);
    let accessible_label = if result() == Some(true) {
        format!("Copied {label}")
    } else {
        format!("Copy {label}")
    };
    rsx! {
        Button {
            class: "copy-control",
            r#type: "button",
            size: ButtonSize::IconSm,
            variant: ButtonVariant::Ghost,
            aria_label: accessible_label.clone(),
            title: accessible_label,
            onclick: move |_| {
                let value = value.clone();
                spawn(async move { result.set(Some(copy_exact_text(value).await)); });
            },
            if result() == Some(true) {
                ClipboardCheck { size: "17px", stroke: "currentColor" }
            } else {
                ClipboardCopy { size: "17px", stroke: "currentColor" }
            }
        }
        span { class: "sr-only", role: "status", aria_live: "polite",
            if result() == Some(true) {
                "Copied {label}"
            } else if result() == Some(false) {
                "Could not copy {label}; select the displayed value instead."
            }
        }
    }
}

#[component]
pub fn InlineCopy(label: String, value: String, #[props(default)] mono: bool) -> Element {
    rsx! {
        span { class: if mono { "inline-copy mono" } else { "inline-copy" },
            span { class: "copy-value", "{value}" }
            CopyControl { label, value }
        }
    }
}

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
    let input_value = value.clone();
    let control_label = label.clone();
    rsx! {
        label { class: "field",
            span { "{label}" }
            div { class: "copy-field",
                input { class: "text-input mono copy-value", value: input_value, readonly: true }
                CopyControl { label: control_label, value }
            }
            span { class: "field-help", "Copy or select the exact displayed value." }
        }
    }
}

#[component]
pub fn JsonInspector(
    value: String,
    #[props(default = "Structured JSON".to_string())] label: String,
) -> Element {
    let aria_label = label.clone();
    let control_value = value.clone();
    rsx! {
        section { class: "copy-block", aria_label,
            CopyControl { label, value: control_value }
            pre { class: "json-inspector", "{value}" }
        }
    }
}

#[component]
pub fn CodeSnippet(code: String, language: String) -> Element {
    rsx! {
        div { class: "code-snippet copy-block", "data-language": language.clone(),
            CopyControl { label: format!("{language} code"), value: code.clone() }
            pre { code { "{code}" } }
        }
    }
}

/// The consequence copy shown before a high-impact or hard-to-reverse action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestructiveAction {
    pub title: String,
    pub realm: String,
    pub environment: String,
    pub target_id: String,
    pub consequence: String,
    pub confirm_label: String,
}

/// Confirmation for a destructive action. `action` is `None` while nothing is
/// pending, which is also what closes the dialog.
///
/// The dialog stays mounted and is driven by `open` rather than being mounted
/// already-open. The underlying primitive injects its focus-trap script when its
/// root mounts and arms the trap from an effect keyed on `open`; mounting an
/// already-open dialog therefore runs that effect before the deferred script has
/// loaded and never re-runs it, leaving the dialog untrapped, unfocused, and
/// unable to restore focus on dismissal.
#[component]
pub fn DestructiveActionDialog(
    action: Option<DestructiveAction>,
    on_open_change: EventHandler<bool>,
    on_confirm: EventHandler<MouseEvent>,
) -> Element {
    let open = action.is_some();
    let action = action.unwrap_or_default();
    let DestructiveAction {
        title,
        realm,
        environment,
        target_id,
        consequence,
        confirm_label,
    } = action;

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
    use super::{CLIPBOARD_SCRIPT, CodeSnippet, CopyField, JsonInspector, ProductMark};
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
        assert!(html.contains("aria-label=\"Copy Issuer\""));
        assert!(html.contains("<svg"));
    }

    #[test]
    fn json_and_code_blocks_have_accessible_clipboard_controls() {
        let mut dom = VirtualDom::new(|| {
            rsx! {
                JsonInspector { label: "Safe JSON".to_string(), value: "{\"id\":\"rlm_exact\"}".to_string() }
                CodeSnippet { language: "toml".to_string(), code: "key = \"exact\"".to_string() }
            }
        });
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("aria-label=\"Copy Safe JSON\""));
        assert!(html.contains("aria-label=\"Copy toml code\""));
        assert!(html.contains("rlm_exact"));
        assert!(html.contains("key ="));
        assert!(html.contains("exact"));
        assert!(CLIPBOARD_SCRIPT.contains("navigator.clipboard.writeText(value)"));
        assert!(CLIPBOARD_SCRIPT.contains("dioxus.recv()"));
    }

    #[test]
    fn product_mark_uses_the_supplied_lock_asset_with_decorative_alt_text() {
        let mut dom = VirtualDom::new(|| rsx! { ProductMark {} span { "Auth360" } });
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("lock"));
        assert!(html.contains("alt=\"\""));
        assert!(html.contains("Auth360"));
        assert!(!html.contains(">A<"));
    }
}
