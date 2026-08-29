//! `/tenants/:tenant_id/realms/:realm_id/groups[/:group_id]`.

use dioxus::prelude::*;

use crate::features::realm::{RealmContext, RealmSection};

#[component]
pub fn TenantRealmGroups(tenant_id: String, realm_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::overview::RealmListPage { context, section: RealmSection::Groups } }
}

#[component]
pub fn TenantRealmGroup(tenant_id: String, realm_id: String, group_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::groups::RealmGroupDetailPage { context, group_id } }
}
