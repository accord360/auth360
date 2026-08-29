//! `/realm/:realm_id/resources[/:resource_id]` (standalone mode).

use dioxus::prelude::*;

use crate::features::realm::RealmContext;

#[component]
pub fn StandaloneRealmResources(realm_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::resources::RealmResourcesPage { context } }
}

#[component]
pub fn StandaloneRealmResource(realm_id: String, resource_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::resources::RealmResourceDetailPage { context, resource_id } }
}
