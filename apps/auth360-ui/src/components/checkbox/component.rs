use dioxus::prelude::*;
use dioxus_icons::lucide::Check;
use dioxus_primitives::checkbox::{self, CheckboxState};
use dioxus_primitives::{dioxus_attributes::attributes, merge_attributes};

#[css_module("/src/components/checkbox/style.css")]
struct Styles;

#[component]
pub fn Checkbox(
    checked: bool,
    #[props(default)] disabled: bool,
    #[props(default)] on_checked_change: Callback<bool>,
    #[props(extends = GlobalAttributes)] attributes: Vec<Attribute>,
) -> Element {
    let base = attributes!(button {
        class: Styles::dx_checkbox
    });
    let merged = merge_attributes(vec![base, attributes]);

    let checkbox_state = use_memo(use_reactive!(|checked| Some(if checked {
        CheckboxState::Checked
    } else {
        CheckboxState::Unchecked
    })));

    rsx! {
        checkbox::Checkbox {
            checked: checkbox_state,
            disabled,
            on_checked_change: move |state: CheckboxState| {
                on_checked_change.call(bool::from(state));
            },
            attributes: merged,
            checkbox::CheckboxIndicator {
                class: Styles::dx_checkbox_indicator,
                Check {
                    size: "0.72rem",
                    stroke: "currentColor",
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(app: fn() -> Element) -> String {
        let mut dom = VirtualDom::new(app);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn checkbox_renders_checked_state_and_indicator() {
        let html = render(|| {
            rsx! {
                Checkbox {
                    checked: true,
                    aria_label: "Require DPoP",
                }
            }
        });
        assert!(html.contains("role=\"checkbox\""));
        assert!(html.contains("aria-checked=\"true\""));
        assert!(html.contains("data-state=\"checked\""));
        assert!(html.contains("aria-label=\"Require DPoP\""));
    }

    #[test]
    fn checkbox_renders_unchecked_state() {
        let html = render(|| {
            rsx! {
                Checkbox {
                    checked: false,
                    aria_label: "Require DPoP",
                }
            }
        });
        assert!(html.contains("aria-checked=\"false\""));
        assert!(html.contains("data-state=\"unchecked\""));
    }

    #[test]
    fn checkbox_respects_disabled() {
        let html = render(|| {
            rsx! {
                Checkbox {
                    checked: false,
                    disabled: true,
                    aria_label: "Require DPoP",
                }
            }
        });
        assert!(html.contains("data-disabled=true"));
        assert!(html.contains("disabled=true"));
    }
}
