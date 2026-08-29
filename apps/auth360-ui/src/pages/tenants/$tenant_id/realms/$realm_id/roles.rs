//! `/tenants/:tenant_id/realms/:realm_id/roles`.

use dioxus::prelude::*;

use crate::features::realm::RealmContext;

#[component]
pub fn TenantRealmRoles(tenant_id: String, realm_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::roles::RealmRolesPage { context } }
}
