//! `/:..segments` — catch-all for any unmatched console route.

use dioxus::prelude::*;

#[component]
pub fn NotFound(segments: Vec<String>) -> Element {
    rsx! { crate::components::compositions::ErrorState { message: format!("No console route exists for /{}", segments.join("/")), request_id: None } }
}
