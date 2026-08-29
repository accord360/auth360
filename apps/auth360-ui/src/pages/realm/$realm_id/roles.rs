//! `/realm/:realm_id/roles` (standalone mode).

use dioxus::prelude::*;

use crate::features::realm::RealmContext;

#[component]
pub fn StandaloneRealmRoles(realm_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::roles::RealmRolesPage { context } }
}
