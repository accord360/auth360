//! `/tenants/:tenant_id/realms/:realm_id/users[/:realm_user_id]`.

use dioxus::prelude::*;

use crate::features::realm::{RealmContext, RealmSection};

#[component]
pub fn TenantRealmUsers(tenant_id: String, realm_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::overview::RealmListPage { context, section: RealmSection::Users } }
}

#[component]
pub fn TenantRealmUser(tenant_id: String, realm_id: String, realm_user_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::users::RealmUserDetailPage { context, realm_user_id } }
}
