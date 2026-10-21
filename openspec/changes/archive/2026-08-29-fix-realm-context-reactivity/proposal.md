## Why

Switching Realms from the sidebar dropdown leaves every Realm-scoped screen showing the *previous* Realm's data — issuer URLs, readiness checklist, clients, resources, everything — even though the URL, the network requests, and the selector's own displayed state are all correct. This was found while live-verifying the sidebar Realm selector for an unrelated change (`harden-console-controls-and-feedback`) and is a pre-existing bug, not something that change introduced. It directly contradicts `management-console-usability`'s existing "Keep navigation resource state stable" requirement, which already says resources must be fetched when the selected Realm changes — the fetch now happens correctly (see Impact), but the fetched data never reaches the screen.

Root cause is two closure-captured-once bugs stacked on top of each other:

1. `features/realm/overview.rs::use_realm_context`'s `use_resource(move || {...})` captured `tenant_id`/`realm_id` by value on first mount. Already fixed (in the other change, as a prerequisite) with `use_reactive!` — proven correct via debug logging.
2. `pages/tenants/$tenant_id/realms/$realm_id/route.rs` and `pages/realm/$realm_id/route.rs`'s `ProvideRealmContext` writes the resolved `RealmContext` into Dioxus context via `use_context_provider(|| context)`, whose init closure *also* only runs once. Even with (1) fixed and genuinely producing fresh data, every descendant reading `use_context::<RealmContext>()` (~20 call sites) keeps seeing the first Realm ever loaded into that layout instance, because the provider never writes the new value in.

Two remount-via-`key` workarounds on `ProvideRealmContext` were tried and reverted: they didn't fix the staleness and risked tearing down the routed `Outlet` mid-navigation. The correct fix is a `Signal<RealmContext>`-backed provider that consumers read reactively.

Separately, the same closure-captured-once pattern exists at roughly 13 more `use_resource`/`use_server_future` call sites across `features/realm/*.rs`, each fetching data for something that can change while its owning component stays mounted (a different Realm, a different Client, etc.) without the fetch or its render ever refreshing.

## What Changes

- Convert `ProvideRealmContext` (both the managed-mode and standalone-mode copies) to provide `Signal<RealmContext>` instead of a plain `RealmContext`, updating the signal from an effect keyed on the resolved context value.
- Update every `use_context::<RealmContext>()` consumer across `features/realm/*.rs` and `pages/**` (~20 call sites) to read through the signal.
- Audit and fix the same closure-captured-once defect at the remaining `use_resource`/`use_server_future` call sites in `features/realm/{groups,users,client_access,roles,resources}.rs` and the rest of `overview.rs`, using `use_reactive!` wherever the closure depends on a prop that can change without a remount.
- Add a regression test (or extend an existing one) that would have caught this: switching the selected Realm must be observable in rendered output, not just in fetched network requests.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `management-console-usability`: "Keep navigation resource state stable" already requires fetching resources when the selected Realm changes; this adds an explicit scenario that the *rendered* screen reflects the newly selected Realm's data, closing the gap between "resource is fetched" and "screen shows it."

## Impact

- `apps/auth360-ui/src/pages/tenants/$tenant_id/realms/$realm_id/route.rs` and `apps/auth360-ui/src/pages/realm/$realm_id/route.rs` — `ProvideRealmContext` becomes signal-backed.
- `apps/auth360-ui/src/features/realm/*.rs` and `apps/auth360-ui/src/pages/**` — every `use_context::<RealmContext>()` call site (~20) updates its read pattern.
- `apps/auth360-ui/src/features/realm/{groups,users,client_access,roles,resources,overview}.rs` — `use_resource`/`use_server_future` call sites audited and fixed where affected.
- No API, database, or migration changes. No public contract changes — this is UI-internal reactivity, purely restoring already-specified behavior.
