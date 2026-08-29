//! `/tenants/:tenant_id/realms/:realm_id/clients[/:client_id]`.

use dioxus::prelude::*;

use crate::features::realm::RealmContext;

#[component]
pub fn TenantRealmClients(tenant_id: String, realm_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::overview::RealmClientsPage { context } }
}

#[component]
pub fn TenantRealmClient(tenant_id: String, realm_id: String, client_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::overview::RealmClientDetailPage { context, client_id } }
}
