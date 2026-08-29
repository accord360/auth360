use std::time::Duration;

use dioxus::prelude::*;
use dioxus_icons::lucide::{Check, ChevronDown};
use dioxus_primitives::select::{self, SelectGroupLabelProps, SelectMultiProps, SelectOptionProps};
use dioxus_primitives::{dioxus_attributes::attributes, merge_attributes};

pub use dioxus_primitives::select::SelectGroup;

#[css_module("/src/components/select/style.css")]
struct Styles;

/// Pulls `aria-label` out of a Select's attributes so it can also be applied to the trigger.
///
/// A Select's attributes land on its wrapper `div`, which is not focusable and is not what
/// assistive technology announces. Without this, `aria_label: "..."` on a `Select` is silently
/// inert: the trigger button's only accessible name is the selected option's text, so it
/// announces "Amber, collapsed" with no indication of what is being chosen.
fn aria_label_of(attributes: &[Attribute]) -> Option<Attribute> {
    attributes
        .iter()
        .find(|attribute| attribute.name == "aria-label")
        .cloned()
}

/// A superset of `dioxus_primitives::select::SelectProps` with one addition: `placeholder`,
/// threaded through to `SelectValue` for fields with a genuine "nothing selected" state (as
/// opposed to a field like a policy dropdown that always has a real default value). The
/// primitive's own `SelectValue::placeholder` prop isn't reachable through `SelectProps` — it
/// lives one level down, on a sibling component this wrapper already constructs — so this
/// wrapper mirrors the primitive's field list rather than taking `SelectProps<T>` directly.
#[derive(Props, Clone, PartialEq)]
pub struct SelectFieldProps<T: Clone + PartialEq + 'static = String> {
    #[props(default)]
    pub value: Option<ReadSignal<Option<T>>>,
    #[props(default)]
    pub default_value: Option<T>,
    #[props(default)]
    pub on_value_change: Callback<Option<T>>,
    #[props(default)]
    pub disabled: ReadSignal<bool>,
    #[props(default)]
    pub open: ReadSignal<Option<bool>>,
    #[props(default)]
    pub default_open: ReadSignal<bool>,
    #[props(default)]
    pub on_open_change: Callback<bool>,
    #[props(default)]
    pub name: ReadSignal<String>,
    #[props(default = ReadSignal::new(Signal::new(true)))]
    pub roving_loop: ReadSignal<bool>,
    #[props(default = ReadSignal::new(Signal::new(Duration::from_millis(1000))))]
    pub typeahead_timeout: ReadSignal<Duration>,
    /// Shown in the trigger when no option is selected.
    #[props(default)]
    pub placeholder: Option<String>,
    #[props(extends = GlobalAttributes)]
    pub attributes: Vec<Attribute>,
    pub children: Element,
}

#[component]
pub fn Select<T: Clone + PartialEq + 'static>(props: SelectFieldProps<T>) -> Element {
    let base = attributes!(div {
        class: Styles::dx_select
    });
    let trigger_label = aria_label_of(&props.attributes)
        .map(|label| vec![label])
        .unwrap_or_default();
    let merged = merge_attributes(vec![base, props.attributes]);
    let placeholder = props.placeholder.unwrap_or_default();

    rsx! {
        select::Select {
            value: props.value,
            default_value: props.default_value,
            on_value_change: props.on_value_change,
            disabled: props.disabled,
            open: props.open,
            default_open: props.default_open,
            on_open_change: props.on_open_change,
            name: props.name,
            roving_loop: props.roving_loop,
            typeahead_timeout: props.typeahead_timeout,
            attributes: merged,
            select::SelectTrigger {
                class: Styles::dx_select_trigger,
                attributes: trigger_label,
                select::SelectValue { placeholder }
                ChevronDown {
                    class: "dx-select-expand-icon",
                    size: "20px",
                    stroke: "var(--primary-color-7)",
                }
            }
            select::SelectList {
                class: Styles::dx_select_list,
                {props.children}
            }
        }
    }
}

#[component]
pub fn SelectMulti<T: Clone + PartialEq + 'static>(props: SelectMultiProps<T>) -> Element {
    let base = attributes!(div {
        class: Styles::dx_select
    });
    let merged = merge_attributes(vec![base, props.attributes]);

    rsx! {
        select::SelectMulti {
            values: props.values,
            default_values: props.default_values,
            on_values_change: props.on_values_change,
            disabled: props.disabled,
            open: props.open,
            default_open: props.default_open,
            on_open_change: props.on_open_change,
            name: props.name,
            roving_loop: props.roving_loop,
            typeahead_timeout: props.typeahead_timeout,
            attributes: merged,
            select::SelectTrigger {
                class: Styles::dx_select_trigger,
                select::SelectValue {}
                ChevronDown {
                    class: "dx-select-expand-icon",
                    size: "20px",
                    stroke: "var(--primary-color-7)",
                }
            }
            select::SelectList {
                class: Styles::dx_select_list,
                {props.children}
            }
        }
    }
}

#[component]
pub fn SelectGroupLabel(props: SelectGroupLabelProps) -> Element {
    let base = attributes!(div {
        class: Styles::dx_select_group_label
    });
    let merged = merge_attributes(vec![base, props.attributes]);

    rsx! {
        select::SelectGroupLabel {
            id: props.id,
            attributes: merged,
            {props.children}
        }
    }
}

#[component]
pub fn SelectOption<T: Clone + PartialEq + 'static>(props: SelectOptionProps<T>) -> Element {
    let base = attributes!(div {
        class: Styles::dx_select_option
    });
    let merged = merge_attributes(vec![base, props.attributes]);

    rsx! {
        select::SelectOption::<T> {
            value: props.value,
            text_value: props.text_value,
            disabled: props.disabled,
            id: props.id,
            index: props.index,
            aria_label: props.aria_label,
            aria_roledescription: props.aria_roledescription,
            attributes: merged,
            {props.children}
            select::SelectItemIndicator {
                Check {
                    size: "1rem",
                    stroke: "var(--secondary-color-5)",
                }
            }
        }
    }
}
