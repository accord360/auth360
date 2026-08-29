## Context

See `proposal.md` - Why for the root-cause chain. Two facts shape the approach:

- `use_context_provider(|| init)`'s init closure runs exactly once, on the providing component's first mount, regardless of how many times it re-renders afterward with new prop values. Dioxus Router reuses a `#[layout(...)]` component instance (and everything it renders, including `ProvideRealmContext`) across sibling routes that differ only in a path param like `realm_id` — it re-renders the layout with the new prop, it does not remount it. So a plain value provided through context freezes at whatever the layout first received.
- `use_resource`/`use_server_future` closures have the identical hazard: `use_resource(move || { ... })` captures its inputs by value on first mount unless wrapped in `use_reactive!`, which re-runs the closure when the wrapped dependencies change by `PartialEq`.

Both `ProvideRealmContext` (managed-mode: `pages/tenants/$tenant_id/realms/$realm_id/route.rs`; standalone-mode: `pages/realm/$realm_id/route.rs`) hit the first hazard. `use_realm_context` (in `features/realm/overview.rs`, the resource that produces the `RealmContext` those two providers pass down) already had the second hazard and is already fixed with `use_reactive!` in the sibling `harden-console-controls-and-feedback` change — proven correct via debug logging showing it re-fires with the new `realm_id` on every Realm switch.

## Goals / Non-Goals

**Goals:**
- Make `RealmContext` genuinely reactive to a Realm switch: every screen under `ProvideRealmContext` re-renders with the newly selected Realm's data without a manual reload.
- Fix the same closure-captured-once defect anywhere else in `features/realm/*.rs` where it can actually fire (i.e., the closure depends on a prop that can change while the owning component stays mounted).
- Add a test that would fail on the original bug and pass once fixed.

**Non-Goals:**
- Redesigning `RealmContext`'s shape or what it carries (`tenant_id`, `realm_id`, `permissions`).
- Touching the sibling `harden-console-controls-and-feedback` change's Select/Checkbox/Toast work — that change is separate and already in flight.
- A general audit of every `use_resource`/`use_server_future` in the UI crate outside `features/realm/*.rs` — this fix is scoped to the Realm layout's reactivity chain and the screens it feeds.

## Decisions

**Provide `Signal<RealmContext>`, not a plain `RealmContext`.** `ProvideRealmContext` becomes:

```rust
#[component]
fn ProvideRealmContext(context: RealmContext) -> Element {
    let mut ctx_signal = use_context_provider(|| Signal::new(context.clone()));
    use_effect(use_reactive!(|context| ctx_signal.set(context)));
    rsx! { Outlet::<Route> {} }
}
```

`use_context_provider(|| Signal::new(context.clone()))` still only runs its init closure once — but that's fine now, because what it puts in context is a *signal*, not the value itself. The `use_effect` reacts to `context` (the prop, freshly correct on every render since `use_realm_context` is already fixed) and writes the new value into the signal on every change. Every consumer reading through the signal picks up the write reactively, the same way any other `Signal` read inside a tracked scope does.

Alternatives considered:
- **Key-based remount** (`ProvideRealmContext { key: "{realm_id}", context }`, forcing Dioxus to tear down and rebuild the whole subtree on Realm change): tried twice during the discovery of this bug and reverted both times. It didn't fix the staleness in testing, and it forces a full unmount/remount of everything under the routed `Outlet` on every Realm switch — a real risk to any state a screen holds locally (open dialogs, in-progress form input) that a signal-based update doesn't carry.
- **Pass `RealmContext` as a prop down through every route/page component instead of context**: works, but reintroduces exactly the duplication `pages/tenants/$tenant_id/realms/$realm_id/route.rs`'s own doc-comment says this context-provider pattern replaced (12 near-duplicate route-entry wrappers, see `openspec/changes/restructure-ui-into-pages/design.md` Decision 3). Out of proportion for a reactivity bug fix.

**Consumers change from `use_context::<RealmContext>()` to reading through `use_context::<Signal<RealmContext>>()`.** Every one of the ~20 call sites is currently `let context = use_context::<RealmContext>();` followed by using `context` as an owned value (cloned into closures, passed to child components, etc.). The mechanical fix at each site is:

```rust
let context = use_context::<Signal<RealmContext>>()();
```

i.e., read the signal once at the top of the component (same as today) to get an owned `RealmContext` for that render — this keeps every downstream use of `context` in each file unchanged. The component naturally re-renders when the signal changes because reading a signal inside a component body subscribes that component to it, so this alone restores reactivity without touching how `context` is used after that line. Sites that need to react to a *changing* `context` inside their own `use_resource`/`use_server_future` (see next decision) additionally need `use_reactive!`.

**Audit, don't blanket-convert, the other `use_resource`/`use_server_future` sites.** `features/realm/{groups,users,client_access,roles,resources}.rs` each have one or more `use_resource(move || {...})`/`use_server_future(move || {...})` calls inside components that take `context: RealmContext` and/or an id prop (`group_id`, `realm_user_id`, `resource_id`). Two are genuinely reachable without a remount:
- A Realm switch while viewing a Group/User/Client/Resource detail screen, once (1) is fixed and the enclosing route stays mounted with a new `context`.
- Navigating between two different Groups/Users/Resources of the *same kind* via a sibling route (e.g. clicking from one Group's detail page to another) if the router reuses the component the way it reuses `TenantRealmLayout` — needs the same live-verification treatment as the Realm switch got, not an assumption either way.

Each site gets `use_reactive!` over whichever of `context`/`group_id`/`realm_user_id`/`resource_id` it actually depends on, verified live the same way `use_realm_context` was (temporary debug log or direct browser interaction, not just a network-request check — see Risks).

## Risks / Trade-offs

- **A network 200 for the right resource is not evidence the screen updated.** This entire bug survived a prior verification pass specifically because network requests looked correct while the rendered page was stale. Every task in this change that claims a fix must verify the *rendered content*, not just the request log — screenshot or read the DOM, not just `read_network_requests`.
- **`use_effect` runs after render, not during it**, so there's a one-frame window on Realm switch where the signal briefly holds the old value before the effect fires. This is expected and matches ordinary Dioxus reactivity elsewhere in the app (e.g. `PalettePicker`'s own signal-driven `Select`); it is not the bug being fixed here and needs no special handling.
- **Converting ~20 call sites by hand risks a missed one.** Mitigate by grepping for `use_context::<RealmContext>()` after the change and confirming zero matches remain (only `use_context::<Signal<RealmContext>>()` should appear), and by running the full CLAUDE.md check sequence, which will fail to compile on any file still expecting the old type if it uses `context` in a way inconsistent with the new pattern.
