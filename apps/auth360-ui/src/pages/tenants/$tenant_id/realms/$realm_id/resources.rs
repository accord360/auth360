//! `/tenants/:tenant_id/realms/:realm_id/resources[/:resource_id]`.

use dioxus::prelude::*;

use crate::features::realm::RealmContext;

#[component]
pub fn TenantRealmResources(tenant_id: String, realm_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::resources::RealmResourcesPage { context } }
}

#[component]
pub fn TenantRealmResource(tenant_id: String, realm_id: String, resource_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::resources::RealmResourceDetailPage { context, resource_id } }
}
