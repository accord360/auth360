use dioxus::prelude::*;
use dioxus_icons::lucide::{Eye, EyeOff};
use dioxus_primitives::{dioxus_attributes::attributes, merge_attributes};
#[css_module("/src/components/input/style.css")]
struct Styles;

#[component]
pub fn Input(
    oninput: Option<EventHandler<FormEvent>>,
    onchange: Option<EventHandler<FormEvent>>,
    oninvalid: Option<EventHandler<FormEvent>>,
    onselect: Option<EventHandler<SelectionEvent>>,
    onselectionchange: Option<EventHandler<SelectionEvent>>,
    onfocus: Option<EventHandler<FocusEvent>>,
    onblur: Option<EventHandler<FocusEvent>>,
    onfocusin: Option<EventHandler<FocusEvent>>,
    onfocusout: Option<EventHandler<FocusEvent>>,
    onkeydown: Option<EventHandler<KeyboardEvent>>,
    onkeypress: Option<EventHandler<KeyboardEvent>>,
    onkeyup: Option<EventHandler<KeyboardEvent>>,
    onwheel: Option<EventHandler<WheelEvent>>,
    oncompositionstart: Option<EventHandler<CompositionEvent>>,
    oncompositionupdate: Option<EventHandler<CompositionEvent>>,
    oncompositionend: Option<EventHandler<CompositionEvent>>,
    oncopy: Option<EventHandler<ClipboardEvent>>,
    oncut: Option<EventHandler<ClipboardEvent>>,
    onpaste: Option<EventHandler<ClipboardEvent>>,
    #[props(extends=GlobalAttributes)]
    #[props(extends=input)]
    attributes: Vec<Attribute>,
    children: Element,
) -> Element {
    // A caller's `class` must be *merged* with the component's own, not spread over it. Setting
    // `class:` here and then spreading `..attributes` lets any caller-supplied class replace
    // `dx_input` outright, silently stripping the border, background, focus ring and placeholder
    // colour — the input keeps working but stops looking like an input. `Button` already merges;
    // this did not, so every call site passing `class` rendered an unstyled field.
    let base = attributes!(input {
        class: Styles::dx_input,
    });
    let merged = merge_attributes(vec![base, attributes]);

    rsx! {
        input {
            oninput: move |e| _ = oninput.map(|callback| callback(e)),
            onchange: move |e| _ = onchange.map(|callback| callback(e)),
            oninvalid: move |e| _ = oninvalid.map(|callback| callback(e)),
            onselect: move |e| _ = onselect.map(|callback| callback(e)),
            onselectionchange: move |e| _ = onselectionchange.map(|callback| callback(e)),
            onfocus: move |e| _ = onfocus.map(|callback| callback(e)),
            onblur: move |e| _ = onblur.map(|callback| callback(e)),
            onfocusin: move |e| _ = onfocusin.map(|callback| callback(e)),
            onfocusout: move |e| _ = onfocusout.map(|callback| callback(e)),
            onkeydown: move |e| _ = onkeydown.map(|callback| callback(e)),
            onkeypress: move |e| _ = onkeypress.map(|callback| callback(e)),
            onkeyup: move |e| _ = onkeyup.map(|callback| callback(e)),
            onwheel: move |e| _ = onwheel.map(|callback| callback(e)),
            oncompositionstart: move |e| _ = oncompositionstart.map(|callback| callback(e)),
            oncompositionupdate: move |e| _ = oncompositionupdate.map(|callback| callback(e)),
            oncompositionend: move |e| _ = oncompositionend.map(|callback| callback(e)),
            oncopy: move |e| _ = oncopy.map(|callback| callback(e)),
            oncut: move |e| _ = oncut.map(|callback| callback(e)),
            onpaste: move |e| _ = onpaste.map(|callback| callback(e)),
            ..merged,
            {children}
        }
    }
}

#[component]
pub fn PasswordInput(
    oninput: EventHandler<FormEvent>,
    #[props(extends = GlobalAttributes)]
    #[props(extends = input)]
    attributes: Vec<Attribute>,
) -> Element {
    let mut visible = use_signal(|| false);
    let action_label = if visible() {
        "Hide password"
    } else {
        "Show password"
    };

    // Same merge as `Input` above, and on the same shared `dx_input` style rather than the legacy
    // `text-input` class, so the password field matches every other field in a form.
    let base = attributes!(input {
        class: Styles::dx_input,
    });
    let merged = merge_attributes(vec![base, attributes]);

    rsx! {
        div { class: "password-input-control",
            input {
                class: "password-input",
                r#type: if visible() { "text" } else { "password" },
                oninput: move |event| oninput.call(event),
                ..merged
            }
            button {
                class: "password-visibility-toggle",
                r#type: "button",
                aria_label: action_label,
                aria_pressed: visible(),
                title: action_label,
                onclick: move |_| visible.toggle(),
                if visible() {
                    EyeOff { size: "18px", stroke: "currentColor" }
                } else {
                    Eye { size: "18px", stroke: "currentColor" }
                }
            }
        }
    }
}
