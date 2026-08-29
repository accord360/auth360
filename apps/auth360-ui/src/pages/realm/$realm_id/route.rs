//! Layout for every `/realm/:realm_id/**` screen (standalone mode).
//!
//! Resolves the [`crate::features::realm::RealmContext`] once and provides it to every child
//! route via context instead of as a prop — the standalone-mode twin of
//! `pages/tenants/$tenant_id/realms/$realm_id/route.rs`. See
//! `openspec/changes/restructure-ui-into-pages/design.md`, Decision 3.

use dioxus::prelude::*;

use crate::{components::compositions::LoadingTable, features::realm::RealmContext, routes::Route};

#[component]
pub fn StandaloneRealmLayout(realm_id: String) -> Element {
    let context = crate::features::realm::overview::use_realm_context(None, realm_id);
    rsx! {
        match context() {
            None => rsx! { LoadingTable { rows: 4 } },
            Some(context) => rsx! { ProvideRealmContext { context } },
        }
    }
}

#[component]
fn ProvideRealmContext(context: RealmContext) -> Element {
    use_context_provider(|| context);
    rsx! { Outlet::<Route> {} }
}
