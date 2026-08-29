//! Layout for every `/tenants/:tenant_id/realms/:realm_id/**` screen (managed mode).
//!
//! Resolves the [`crate::features::realm::RealmContext`] — replacing the 12 near-duplicate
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
            Some(context) => rsx! { ProvideRealmContext { context, Outlet::<Route> {} } },
        }
    }
}

/// Provides `context` to every descendant via a reactive [`Signal`], re-rendering `children` with
/// the current Realm on every change — never the `RealmContext` value directly. Takes `children`
/// (production always passes `Outlet::<Route> {}`) rather than hardcoding it, so this component's
/// own reactivity can be exercised directly in tests without a full Router.
#[component]
fn ProvideRealmContext(context: RealmContext, children: Element) -> Element {
    // `use_context_provider`'s init closure runs only on first mount, but Dioxus Router
    // re-renders (not remounts) this layout across sibling routes that differ only in
    // `realm_id` — so the provided value must be a signal we keep writing into, not the
    // `RealmContext` itself, or every descendant would freeze on the first Realm loaded here.
    let mut ctx_signal = use_context_provider(|| Signal::new(context.clone()));
    use_effect(use_reactive!(|context| ctx_signal.set(context)));
    rsx! { {children} }
}

#[cfg(test)]
mod tests {
    use super::*;

    static DRIVEN_REALM_ID: GlobalSignal<String> = Signal::global(|| "rlm_first".to_string());

    #[component]
    fn ReadRealmId() -> Element {
        let context = use_context::<Signal<RealmContext>>()();
        rsx! { p { "{context.realm_id}" } }
    }

    #[component]
    fn Harness() -> Element {
        let context = RealmContext {
            tenant_id: None,
            realm_id: DRIVEN_REALM_ID(),
            permissions: Vec::new(),
        };
        rsx! { ProvideRealmContext { context, ReadRealmId {} } }
    }

    /// Regression test for the bug this change fixes: `ProvideRealmContext` used to provide the
    /// `RealmContext` value directly via `use_context_provider(|| context)`, whose init closure
    /// only runs on first mount — so a second render with a *different* `context` prop (exactly
    /// what happens when the sidebar Realm selector switches Realms under the same layout) left
    /// every descendant reading the first Realm forever. `Harness` stands in for
    /// `TenantRealmLayout` re-rendering with a new `RealmContext` (driven here by a signal since
    /// `VirtualDom` fixes root props for its lifetime) — no `mark_all_dirty()`, so the update
    /// reaches `ReadRealmId` only through the real subscription chain this fix relies on: prop
    /// change → `ProvideRealmContext` re-render → its effect → `ctx_signal` write → `ReadRealmId`
    /// re-render. Two `render_immediate_to_vec()` calls are needed because the effect itself only
    /// runs during the first flush; the signal write it produces needs a second flush to reach
    /// `ReadRealmId` — ordinary Dioxus effect timing, not a workaround for this test.
    #[test]
    fn descendant_sees_the_new_realm_after_the_provided_context_changes() {
        let mut dom = VirtualDom::new(Harness);
        dom.rebuild_in_place();
        let first = dioxus_ssr::render(&dom);
        assert!(first.contains("rlm_first"));

        dom.in_runtime(|| *DRIVEN_REALM_ID.write() = "rlm_second".to_string());
        dom.render_immediate_to_vec();
        dom.render_immediate_to_vec();
        let second = dioxus_ssr::render(&dom);
        assert!(second.contains("rlm_second"));
        assert!(!second.contains("rlm_first"));
    }
}
