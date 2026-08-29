//! `/realm/:realm_id/users[/:realm_user_id]` (standalone mode).

use dioxus::prelude::*;

use crate::features::realm::{RealmContext, RealmSection};

#[component]
pub fn StandaloneRealmUsers(realm_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::overview::RealmListPage { context, section: RealmSection::Users } }
}

#[component]
pub fn StandaloneRealmUser(realm_id: String, realm_user_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::users::RealmUserDetailPage { context, realm_user_id } }
}
