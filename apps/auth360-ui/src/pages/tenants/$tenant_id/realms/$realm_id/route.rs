//! Layout for every `/tenants/:tenant_id/realms/:realm_id/**` screen (managed mode).
//!
//! Resolves the [`crate::features::realm::RealmContext`] once — replacing the 12 near-duplicate
//! route-entry wrappers `routes.rs` used to carry, one per `TenantRealm*`/`StandaloneRealm*`
//! variant, each independently resolving the same `Resource` and rendering the same loading
//! state — and provides it to every child route via context instead of as a prop. See
//! `openspec/changes/restructure-ui-into-pages/design.md`, Decision 3.

use dioxus::prelude::*;

use crate::{components::compositions::LoadingTable, features::realm::RealmContext, routes::Route};

#[component]
pub fn TenantRealmLayout(tenant_id: String, realm_id: String) -> Element {
    let context = crate::features::realm::overview::use_realm_context(Some(tenant_id), realm_id);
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
