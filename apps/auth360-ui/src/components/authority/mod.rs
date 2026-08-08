use dioxus::prelude::*;

#[component]
pub fn AuthorityCapabilityUnavailable(name: String) -> Element {
    rsx! {
        div { class: "alert", "data-tone": "warning",
            strong { "{name}" }
            span { " requires a server-authoritative backend capability and is not evaluated in the browser." }
        }
    }
}
