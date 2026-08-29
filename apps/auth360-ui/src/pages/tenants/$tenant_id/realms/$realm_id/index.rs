//! `/tenants/:tenant_id/realms/:realm_id` — the Realm onboarding/quick-start overview.

use dioxus::prelude::*;

use crate::features::realm::RealmContext;

#[component]
pub fn TenantRealm(tenant_id: String, realm_id: String) -> Element {
    let context = use_context::<Signal<RealmContext>>()();
    rsx! { crate::features::realm::overview::RealmOnboardingPage { context } }
}
