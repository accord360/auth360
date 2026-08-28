use dioxus::prelude::*;
use dioxus_icons::lucide::{ClipboardCheck, ClipboardCopy, Moon, Sun};

use crate::components::alert_dialog::{
    AlertDialog, AlertDialogAction, AlertDialogActions, AlertDialogCancel, AlertDialogDescription,
    AlertDialogTitle,
};
use crate::components::button::{Button, ButtonSize, ButtonVariant};
use crate::components::input::Input;
use crate::components::select::{Select, SelectOption};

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

/// Runs synchronously in `<head>`, before first paint, so an explicit stored
/// preference is applied before the SSR-rendered (OS-preference) markup ever
/// shows. Never touches the server: this only runs once hydrated in a browser.
///
/// Both theme axes are applied here. SSR cannot know either value, so the server
/// renders default-palette, OS-mode markup and this corrects it before paint;
/// splitting the two reads would let one axis flash the default. An absent,
/// unknown, or unreadable palette falls back to the default rather than leaving
/// an attribute that matches no block.
const THEME_BOOTSTRAP_SCRIPT: &str = r#"
(function () {
  try {
    var stored = window.localStorage.getItem("auth360-theme");
    if (stored === "light" || stored === "dark") {
      document.documentElement.dataset.theme = stored;
    }
  } catch (_) {}
  try {
    var palette = window.localStorage.getItem("auth360-palette");
    var supported = ["emerald", "indigo", "amber", "slate"];
    document.documentElement.dataset.palette =
      supported.indexOf(palette) === -1 ? "emerald" : palette;
  } catch (_) {
    document.documentElement.dataset.palette = "emerald";
  }
})();
"#;

const THEME_TOGGLE_SCRIPT: &str = r#"
try {
  var current = document.documentElement.dataset.theme;
  if (current !== "light" && current !== "dark") {
    current = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  var next = current === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  window.localStorage.setItem("auth360-theme", next);
  return next;
} catch (_) {
  return "light";
}
"#;

/// Sets `[data-theme]` from `localStorage` before first paint. Mount once,
/// in the app shell's document head, alongside the stylesheets.
#[component]
pub fn ThemeBootstrapScript() -> Element {
    rsx! { document::Script { "{THEME_BOOTSTRAP_SCRIPT}" } }
}

/// A visible light/dark toggle. SSR renders the OS-preference icon (no
/// `data-theme` is known server-side); the click handler reads and flips the
/// live DOM attribute plus `localStorage`, so it stays correct regardless of
/// whether the bootstrap script already corrected the attribute.
#[component]
pub fn ThemeToggle() -> Element {
    let mut is_dark = use_signal(|| false);
    rsx! {
        Button {
            r#type: "button",
            size: ButtonSize::IconSm,
            variant: ButtonVariant::Ghost,
            aria_label: "Toggle light and dark theme",
            title: "Toggle theme",
            onclick: move |_| {
                spawn(async move {
                    let evaluator = document::eval(THEME_TOGGLE_SCRIPT);
                    if let Ok(theme) = evaluator.join::<String>().await {
                        is_dark.set(theme == "dark");
                    }
                });
            },
            if is_dark() {
                Moon { size: "16px", stroke: "currentColor" }
            } else {
                Sun { size: "16px", stroke: "currentColor" }
            }
        }
    }
}

/// Reads the palette the document is currently showing, so the picker's pressed
/// state is correct after hydration regardless of what SSR rendered.
const PALETTE_READ_SCRIPT: &str = r#"
try {
  return document.documentElement.dataset.palette || "emerald";
} catch (_) {
  return "emerald";
}
"#;

/// Applies a palette and persists it. Mirrors `THEME_TOGGLE_SCRIPT`: writes the
/// live DOM attribute and `localStorage` together, so it stays correct whether or
/// not the bootstrap script already ran.
const PALETTE_SELECT_SCRIPT: &str = r#"
const choice = await dioxus.recv();
try {
  document.documentElement.dataset.palette = choice;
  window.localStorage.setItem("auth360-palette", choice);
} catch (_) {}
return true;
"#;

/// The three overlapping colour discs that stand for one palette: its accent, its
/// strong accent, and its muted surface, so a palette is recognisable before it is
/// applied. Purely decorative - the option's text carries the accessible name.
#[component]
fn PaletteOrbs(slug: String) -> Element {
    rsx! {
        span { class: "palette-orbs", aria_hidden: "true",
            span { class: "palette-orb", "data-swatch": "{slug}", "data-tone": "accent" }
            span { class: "palette-orb", "data-swatch": "{slug}", "data-tone": "strong" }
            span { class: "palette-orb", "data-swatch": "{slug}", "data-tone": "muted" }
        }
    }
}

/// Selects the colour palette, independent of the light/dark mode `ThemeToggle`
/// controls. Uses the shared `Select` wrapper - whose options accept rich children,
/// unlike a native `select` - so each palette shows its overlapping colour discs.
#[component]
pub fn PalettePicker() -> Element {
    let mut active = use_signal(|| Some(crate::theme::DEFAULT_PALETTE.to_string()));

    use_effect(move || {
        spawn(async move {
            let evaluator = document::eval(PALETTE_READ_SCRIPT);
            if let Ok(palette) = evaluator.join::<String>().await {
                active.set(Some(palette));
            }
        });
    });

    rsx! {
        div { class: "palette-picker",
            // The shared `Select`'s trigger renders only the option's text, and its own
            // classes are content-hashed per build so they cannot be targeted from here.
            // Showing the active palette's discs alongside the trigger keeps the colours
            // visible while the list is closed, without forking the shared component.
            PaletteOrbs { slug: active().unwrap_or_else(|| crate::theme::DEFAULT_PALETTE.to_string()) }
            Select::<String> {
                value: ReadSignal::new(active),
                aria_label: "Colour palette",
                on_value_change: move |choice: Option<String>| {
                    let Some(choice) = choice else { return };
                    spawn(async move {
                        let evaluator = document::eval(PALETTE_SELECT_SCRIPT);
                        if evaluator.send(choice.clone()).is_ok()
                            && evaluator.join::<bool>().await.unwrap_or(false)
                        {
                            active.set(Some(choice));
                        }
                    });
                },
                for (index , palette) in crate::theme::PALETTES.iter().copied().enumerate() {
                    SelectOption::<String> {
                        key: "{palette.slug}",
                        index,
                        value: palette.slug.to_string(),
                        text_value: palette.label.to_string(),
                        PaletteOrbs { slug: palette.slug.to_string() }
                        span { class: "palette-option-label", "{palette.label}" }
                    }
                }
            }
        }
    }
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

/// Shared page heading for every console surface. Keeping heading, summary, and action alignment
/// in one component prevents individual features from drifting as copy length changes.
#[component]
pub fn ConsolePageHeader(
    title: String,
    description: String,
    #[props(default)] eyebrow: Option<String>,
    children: Element,
) -> Element {
    rsx! {
        header { class: "flex items-start justify-between gap-4 mb-6",
            div { class: "grid min-w-0 content-start",
                if let Some(eyebrow) = eyebrow { p { class: "m-0 mb-[0.55rem] text-accent-strong text-[0.7rem] font-extrabold tracking-[0.1em] uppercase", "{eyebrow}" } }
                h1 { class: "m-0 text-[clamp(1.45rem,2vw,2rem)] tracking-[-0.03em]", "{title}" }
                p { class: "max-w-[52rem] mt-[0.35rem] text-text-muted leading-[1.5]", "{description}" }
            }
            div { class: "page-actions", {children} }
        }
    }
}

/// Shared bordered surface with a consistently aligned heading and optional actions.
#[component]
pub fn ConsolePanel(
    title: String,
    #[props(default)] actions: Option<Element>,
    children: Element,
) -> Element {
    rsx! {
        section { class: "rounded-lg border border-border bg-surface shadow-[var(--shadow)]",
            div { class: "flex items-center justify-between gap-4 px-[1.1rem] py-4 border-b border-border",
                h2 { class: "m-0 text-[0.94rem]", "{title}" }
                if let Some(actions) = actions { div { class: "panel-actions", {actions} } }
            }
            div { class: "p-[1.1rem]", {children} }
        }
    }
}

/// Wraps related actions so their baseline and wrapping rules remain uniform across pages.
#[component]
pub fn ConsoleActionRow(children: Element) -> Element {
    rsx! { div { class: "console-action-row", {children} } }
}

/// One location in the console breadcrumb. Ancestors carry a route; the final current-page item
/// deliberately does not, matching the navigation semantics exposed by the console top bar.
#[derive(Clone, PartialEq)]
pub struct BreadcrumbSegment {
    pub label: String,
    pub destination: Option<crate::routes::Route>,
}

/// Dioxus-native breadcrumb composition shared by console shells. The structure mirrors the
/// familiar linked-ancestors/current-page pattern while keeping routing and theme ownership in
/// this application.
#[component]
pub fn ConsoleBreadcrumb(segments: Vec<BreadcrumbSegment>) -> Element {
    let last_index = segments.len().saturating_sub(1);
    rsx! {
        nav { class: "console-breadcrumb", aria_label: "Breadcrumb",
            ol { class: "console-breadcrumb-list",
                for (index, segment) in segments.into_iter().enumerate() {
                    li { key: "breadcrumb-{index}", class: "console-breadcrumb-item",
                        if let Some(destination) = segment.destination {
                            Link { class: "console-breadcrumb-link", to: destination, "{segment.label}" }
                        } else {
                            span { class: "console-breadcrumb-current", aria_current: "page", "{segment.label}" }
                        }
                    }
                    if index < last_index {
                        li { class: "console-breadcrumb-separator", aria_hidden: "true", "/" }
                    }
                }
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
                    p { class: "font-mono text-[0.76rem]", "Request {request_id}" }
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
        label { class: "grid content-start gap-[0.38rem]",
            span { "{label}" }
            div { class: "copy-field",
                Input { class: "font-mono copy-value", value: input_value, readonly: true }
                CopyControl { label: control_label, value }
            }
            span { class: "text-text-muted text-[0.72rem] leading-[1.4]", "Copy or select the exact displayed value." }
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

/// A reusable confirmation trigger for lifecycle operations. The mutation remains owned by the
/// calling feature; this component standardizes the irreversible-action acknowledgement.
#[component]
pub fn ConfirmDestructiveAction(
    label: String,
    title: String,
    target_id: String,
    consequence: String,
    #[props(default)] disabled: bool,
    on_confirm: EventHandler<MouseEvent>,
) -> Element {
    let mut open = use_signal(|| false);
    let action = if open() {
        Some(DestructiveAction {
            title,
            realm: "Management Console".to_string(),
            environment: "current environment".to_string(),
            target_id,
            consequence,
            confirm_label: label.clone(),
        })
    } else {
        None
    };
    rsx! {
        Button {
            variant: ButtonVariant::Destructive,
            r#type: "button",
            disabled,
            onclick: move |_| open.set(true),
            "{label}"
        }
        DestructiveActionDialog {
            action,
            on_open_change: move |is_open| open.set(is_open),
            on_confirm: move |event| {
                open.set(false);
                on_confirm.call(event);
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CLIPBOARD_SCRIPT, CodeSnippet, ConfirmDestructiveAction, ConsoleActionRow,
        ConsolePageHeader, ConsolePanel, CopyField, JsonInspector, ProductMark,
    };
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

    #[test]
    fn console_layout_primitives_keep_headings_panels_and_action_rows_semantic() {
        let mut dom = VirtualDom::new(|| {
            rsx! {
                ConsolePageHeader {
                    title: "Resource Sets".to_string(),
                    description: "Scoped management coverage.".to_string(),
                    eyebrow: Some("Management".to_string()),
                    button { class: "button", "Create Resource Set" }
                }
                ConsolePanel {
                    title: "Roles".to_string(),
                    actions: Some(rsx! { button { class: "button", "Edit" } }),
                    p { "Content" }
                }
                ConsoleActionRow { button { class: "button", "Save" } }
            }
        });
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("grid min-w-0 content-start"));
        assert!(html.contains("panel-actions"));
        assert!(html.contains("console-action-row"));
    }

    #[test]
    fn destructive_actions_are_confirmed_before_the_calling_feature_mutates() {
        let mut dom = VirtualDom::new(|| {
            rsx! { ConfirmDestructiveAction {
                label: "Delete Group".to_string(),
                title: "Delete Management Group?".to_string(),
                target_id: "grp_example".to_string(),
                consequence: "This cannot be undone.".to_string(),
                on_confirm: move |_| {},
            } }
        });
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("Delete Group"));
        assert!(html.contains("data-style=\"destructive\""));
        assert!(
            !html.contains("This cannot be undone."),
            "dialog stays closed initially"
        );
    }
}
