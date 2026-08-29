//! `/realm/:realm_id/clients[/:client_id]` (standalone mode).

use dioxus::prelude::*;

use crate::features::realm::RealmContext;

#[component]
pub fn StandaloneRealmClients(realm_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::overview::RealmClientsPage { context } }
}

#[component]
pub fn StandaloneRealmClient(realm_id: String, client_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::overview::RealmClientDetailPage { context, client_id } }
}
