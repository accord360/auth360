---
name: build-or-modify-ui-feature
description: Build or modify a UI feature in a Dioxus project - a new page, a shared component, or a change to an existing screen. Use for UI feature work, adding a page, adding or vendoring a component, or restyling a screen in any Dioxus (Rust) frontend. Covers where code goes, when to vendor a Dioxus component vs. hand-roll one, Tailwind-first styling, CSS-variable theming, the SSR+hydration rules a Dioxus fullstack app requires, and launching the dev server to verify the change in a real browser.
---

# Build or modify a UI feature

This skill assumes a **Dioxus** frontend (Rust). Never introduce a second
frontend framework, a client-side router, a CSS-in-JS library, or a
state-management library into a Dioxus project — Dioxus + Tailwind + the
project's own shared component wrappers are the whole stack. If the project
also has a spec/proposal workflow (an `openspec`-style change process, an RFC
process, etc.), follow it for new user-visible behavior; this skill covers
implementation mechanics, not whether a change needs sign-off first.

## If the app is SSR/fullstack, respect the render lifecycle — it is not an SPA

Dioxus fullstack apps (`server` feature, native, plus a `web` feature building
to `wasm32-unknown-unknown`) render on the server first and hydrate in the
browser. A pure `dx serve --platform web` SPA build doesn't hit these, but any
project with a fullstack/SSR feature split does, and the failure modes are
silent until you hit them:

- **Never fire a side effect during a component's very first render.** Doing
  so from `use_hook`, or any code path that can run during initial mount,
  breaks hydration (`hydrate_node` errors) — the portal/DOM content differs
  between the server-rendered pass and the client's pre-hydration pass. Fire
  side effects only from an event handler, a `spawn`ed async callback, or a
  `use_effect` body.
- **`use_context_provider(|| value)`'s init closure runs once, on first mount,
  and does not rerun** when a re-rendering (not remounting) layout receives a
  new value — e.g. a route layout reused across sibling routes that differ
  only in a path param. If descendants must track a value that can change
  without a remount, provide `Signal::new(value)` and keep it live with
  `use_effect(use_reactive!(|value| signal.set(value)))`; read it downstream
  as `use_context::<Signal<T>>()()`.
- **Any `use_resource`/`use_server_future`/`use_memo` closure that reads a
  prop or signal must declare that dependency with `use_reactive!`** (e.g.
  `use_resource(use_reactive!(|context| async move { ... }))`), or the
  closure freezes on whatever it captured at first mount and silently stops
  tracking changes. A plain `move || async move { ... }` closure over a value
  that can change while the component stays mounted is a latent bug.

## Recommended project structure — file-based routing

When a project doesn't already have an established structure, organize it
this way (TanStack Start-style file-based routing translated to Dioxus); when
it does, follow the existing convention instead of introducing a second one:

- **`src/pages/**`** — one file per route. `index.rs` is a segment's own page;
  a `$param/` directory marks a segment that fans out into a subtree;
  `route.rs` inside a `$param/` directory is that segment's layout (resolves
  shared data once, renders `Outlet::<Route>{}`); a root layout file (e.g.
  `__root.rs`) is the outermost shell. A page here is either a full page
  body, or — when the real logic is reused by more than one page — a thin
  wrapper that delegates into `features/**`.
- **`src/features/**`** — reusable feature logic mounted by *more than one*
  `pages/**` entry. If a piece of logic only has one caller, it belongs in
  `pages/**` next to that caller, not here — this directory is not a second
  parking lot for anything that "feels reusable."
- **`src/components/**`** — shared, themed UI wrappers, in two lanes:
  - `src/components/<name>/` — this project's own wrappers (buttons, inputs,
    selects, checkboxes, toasts, …): `dioxus-primitives`-backed, styled per
    the theming rules below, following one consistent
    attribute-merging/scoped-CSS pattern across every wrapper.
  - `src/components/ui/<name>/` — components vendored verbatim from the
    Dioxus component registry via `dx components add` (see below), kept in
    their own subtree so it's obvious at a glance what came from Dioxus vs.
    what the project hand-built or customized. Once a `ui/` component needs
    real customization beyond the fixups below, move/promote it into
    `components/<name>/` proper.
  - `src/components/compositions/*` (or similar) — cross-cutting pieces
    composed from the above.

Never place a page body outside `pages/**`, reusable feature logic outside
`features/**`, or a shared control outside `components/**`. If the project has
a raw-control guard (a source-scan test forbidding raw `button`/`select`/
checkbox/radio `input` outside the shared wrappers), run it after moving or
adding a screen; if it doesn't have one yet and the project is large enough to
benefit, consider adding one.

## Always vendor from the Dioxus component registry first

Before hand-writing a wrapper for any interactive control, check whether
Dioxus already ships one:

```sh
dx components list                                          # see what's available
dx components add <name> --module-path src/components/ui    # vendor it
```

Passing `--module-path src/components/ui` every time keeps vendored
components separate from the project's own hand-built wrappers — the default
(`src/components`) would land it in the same directory and blur that
distinction. Never hand-roll a themed wrapper for a control the registry
already has (combobox, dialog, tabs, tooltip, slider, switch, and more — run
`dx components list` for the current catalog) — vendor it, then apply the
project's own Tailwind/token treatment on top.

**Known gotchas with `dx components add`, verified directly against a live
run of the tool (dioxus-cli 0.7.x):**

1. **Fix the `#[css_module("...")]` path.** The generated `component.rs`
   always hardcodes the *default* path (`/src/components/<name>/style.css`)
   regardless of `--module-path` — it does not account for the custom
   location. Left as generated, the crate fails to compile with `Asset at
   /src/components/<name>/style.css doesn't exist`. Edit it to the real path,
   e.g. `/src/components/ui/<name>/style.css`.
2. **Register the module.** `dx components add` writes the vendored
   directory's own `mod.rs` correctly (`pub mod <name>;`) but does not wire
   that directory itself into the crate. Add `pub mod ui;` (or whatever the
   vendored directory is named) to `src/components/mod.rs` once — not per
   component; later `dx components add` calls reuse the same directory.
3. **Run the formatter.** Generated code is not guaranteed formatter-clean
   (multi-line attribute-builder blocks, import ordering) — format
   immediately, before it shows up as unrelated noise in a later diff.

It will not duplicate an already-present Cargo dependency (`dioxus-primitives`,
`dioxus-icons`) if the project already depends on them — safe to run
repeatedly across different components.

## Theming: CSS variables, shadcn-style — never a hardcoded color

Set up (or, if already present, follow) theming the way shadcn/ui popularized
for the web: semantic CSS custom properties, not hardcoded colors anywhere in
component code. Concretely:

- Define a small set of semantic tokens (surface, text, border, accent, muted
  text, focus ring, …) as CSS custom properties, with light/dark values (CSS
  `light-dark()` or a `[data-theme]`/media-query pair). Every component reads
  a token, never a literal color, so switching mode or palette re-themes the
  whole app with zero component-level code.
- The vendored `dioxus-primitives` component library ships its own greyscale
  ramp (typically `--primary-color`, `--primary-color-1..N`,
  `--secondary-color`, `--secondary-color-1..N`, `--focused-border-color`)
  instead of the project's own tokens. Bridge that ramp onto the project's
  semantic tokens in **its own stylesheet**, loaded after both the vendored
  theme file and the project's own base stylesheet — folding this bridge into
  another stylesheet, or duplicating it per-`:root`, tends to get silently
  merged away or stripped by CSS-bundling asset pipelines (Lightning CSS and
  similar minifiers merge or drop rules a naive text diff won't show you).
  Verify the built/minified output, not just the source, after any change
  here.
- **The practical payoff:** a component vendored via `dx components add`
  needs *no theming work at all* as long as its generated `style.css` reads
  the same `--primary-*`/`--secondary-*`/`--focused-border-color` names —
  it does by default, because it comes from the same `dioxus-primitives`
  theme family the bridge targets.

Rules that follow from this:

- **Never hardcode a color** in a component's own stylesheet, in a Tailwind
  arbitrary-value utility (e.g. `bg-[#1a1a1a]`), or in an inline style. Every
  color resolves through a token: the project's own semantic tokens directly
  for a hand-built wrapper, or the vendored `--primary-*`/`--secondary-*`
  names (already bridged) for anything vendored via `dx components add`.
- **Never edit a vendored component's generated CSS to "fix" its colors.** If
  it looks wrong in one mode or palette, the bug is almost always in the
  bridge's mapping, not the component — fix the bridge once, and every
  control sharing that vendored variable is fixed with it.
- **If a new component needs a visual role the existing bridge doesn't cover**
  (rare), add a new semantic token to every mode/palette definition first,
  then map it in the bridge — never inline a one-off literal to route around
  either file.
- **A broken bridge mapping is a silent, purely visual failure** — no test
  suite can catch a control that stayed grey while the rest of the page
  recolored. After adding or touching anything theme-related, switch mode
  and/or palette live in the browser and confirm the change actually reaches
  the control (see the live-verification step below).

## Tailwind-first styling

Prefer Tailwind utility classes inline in `rsx!` markup for layout, spacing,
typography, and simple state/responsive variants. Reach for hand-written CSS
only when Tailwind genuinely cannot express the rule — a `:hover`/`:has()`
-driven selector a `class:` string can't cleanly express, or a class reused
enough across screens to deserve a name. Never introduce a second color
literal or a competing color scale; every color must resolve through the same
semantic tokens Tailwind's own theme mapping (`@theme` in a CSS-first config)
uses.

Set up Tailwind for Dioxus following the official guide
(<https://dioxuslabs.com/learn/0.7/guides/utilities/tailwind/>): CSS-first
config via `@import "tailwindcss"` and an `@source` directive pointed at the
Rust source tree (no `tailwind.config.js`), a generated stylesheet loaded via
`document::Stylesheet { href: asset!("/assets/tailwind.css") }`, regenerated
with the Tailwind CLI (`npx @tailwindcss/cli -i ./input.css -o
./assets/tailwind.css --minify` or the project's equivalent script). Commit
the generated CSS so a plain `cargo build`/`test`/`clippy` never needs Node
installed — only a contributor changing styles needs to run the regenerate
step locally.

## Write a basic unit test for every component

Every shared component (hand-built or vendored) should have at least one
`#[cfg(test)] mod tests` SSR-render test verifying its default and one
interesting prop state:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    fn render(app: fn() -> Element) -> String {
        let mut dom = VirtualDom::new(app);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn my_component_renders_its_accessible_state() {
        let html = render(|| rsx! { MyComponent { /* ... */ } });
        assert!(html.contains(/* ... */));
    }
}
```

**Critical caveat, verified directly against a `dioxus-primitives`-based
combobox:** any popover/portal-gated primitive (a combobox's option list, a
select's listbox, a dialog's content, a toast's viewport) only renders its
closed-state trigger markup in a plain `dioxus_ssr::render` pass — the
open-state content is gated on a `render()` context flag that only becomes
true client-side, after the popover opens. An SSR test asserting on
option/dialog/toast *content* will fail even when the component is correct;
assert on the trigger's ARIA wiring (`role`, `aria-expanded`, `data-state`,
`placeholder`) instead, and verify open-state content live in the browser —
see the next step.

## Workflow

1. Find the closest existing page, feature, or component and follow its
   pattern before inventing a new one.
2. Decide placement: route-exclusive → `pages/**`; reused by more than one
   page → `features/**`; a new interactive control → `components/**` (vendor
   via `dx components add` first if the registry has it, otherwise hand-write
   it following an existing wrapper's pattern); a composition of existing
   controls → a compositions/shared-layout directory.
3. Style with inline Tailwind utility classes first; only add hand-written CSS
   per the styling rules above.
4. Write the page/component against the SSR+hydration rules above from the
   start — retrofitting a `use_reactive!` fix after shipping is a much more
   expensive way to find these bugs.
5. Add at least one SSR-render unit test per new or changed component, scoped
   to what SSR actually produces (see the popover caveat above).
6. Run the formatter, the project's Clippy/lint configuration for every
   relevant build target (a fullstack project typically has separate
   server/native and wasm/web checks — run both, not just one), and its test
   suite.
7. **Look at it — verify the browser render matches the source, for every UI
   change, not only ones with open/closed state or hydration timing.** A
   passing test/lint run proves the markup is well-formed, not that it
   renders correctly, is themed correctly, or is usable.
   - Launch the dev server and block until it's actually serving, instead of
     guessing with a fixed sleep:
     `.claude/skills/build-or-modify-ui-feature/launch-dev-server.py <app-dir> [--port PORT] [--max-wait SECONDS]`
     (defaults: port `8080`, 90s max wait — a first compile can take a while,
     which is exactly why this polls instead of sleeping a fixed amount). It
     refuses to start a second copy on a port already in use; if the app is
     already running (e.g. your own `dx serve`), skip the script and drive
     that instance directly instead. It prints the real `dx serve` pid — stop
     it with `kill <pid>` when you're done.
   - **Confirm you actually launched SSR, not a client-only SPA shell,**
     before trusting anything below: `curl -s http://localhost:<port>/ | grep
     '<some-text-the-page-should-render>'`. A hit means the server sent real
     markup — a fullstack/SSR build, where the hydration rules above apply. A
     miss (only a bare mount `<div>`) means this is a client-only build that
     can't reproduce hydration bugs at all; say so rather than treating the
     verification below as having covered them.
   - Drive the running app with a browser-automation tool (e.g. the
     `claude-in-chrome` MCP tools) and check what actually renders against
     what the change should produce — don't just confirm *something* painted:
     - Navigate to the affected page, then read its rendered text/structure
       (`get_page_text` / `read_page`) and compare it to the component's
       source, not just its visible label.
     - `find` the specific element the change touched and check its
       attributes — `href`, `aria-*`, `data-state`, `disabled` — match what
       the code sets.
     - For an interactive control, click it and re-check the page afterward
       (`find` the element again — its accessible name/state should reflect
       the change) rather than eyeballing the closed state alone. **Click by
       pixel coordinate from a screenshot, not by element `ref`** — verified
       against a toggle-style control: a `ref` click can silently no-op (the
       tool call still reports success) while a coordinate click at the same
       on-screen spot works. Screenshot, click the coordinate, then verify
       the result — don't trust a `ref` click just because it returned ok.
     - Check console errors with `read_console_messages`, and mind the
       ordering: the tool can't attach to a browser-internal/blank tab, so
       navigate once first, call `read_console_messages` to arm tracking
       (tracking starts from that call, not from page load), then reload or
       re-navigate before the interaction you want console coverage for. A
       hydration mismatch shows up here and nowhere else — by the time
       `get_page_text`/`read_page` show you the DOM, hydration has already
       run and patched over any server/client markup difference.
   - This is required before calling any UI change done, whether it touched
     one component or a whole page.
8. If the project has a spec/proposal workflow for new user-visible behavior,
   use it before implementation; this skill covers implementation mechanics
   only.

## Guardrails

- Never introduce a second frontend framework, router, or styling system into
  a Dioxus project.
- Never hand-roll a raw HTML control (`button`, `select`, checkbox/radio
  `input`) when a themed wrapper already exists in `components/**` or the
  Dioxus registry offers one via `dx components add`.
- Never place page-exclusive content in `features/**`, or multi-page-shared
  content in `pages/**` — check callers before deciding.
- Keep `components/ui/<name>/` limited to what `dx components add` generates
  plus the fixups above; real customization belongs in `components/<name>/`.
- Never duplicate a Tailwind-expressible rule as hand-written CSS, or
  introduce a color literal that bypasses the semantic token scale.
- Never assert on popover/portal content in an SSR test — verify it live.
