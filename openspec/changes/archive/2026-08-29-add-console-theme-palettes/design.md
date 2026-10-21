## Context

See `proposal.md` — Why. The constraints that shape the approach:

- **Mode is expressed through `light-dark()`, not duplicated blocks.** `assets/main.css` defines its tokens as `--accent: light-dark(#176b46, #62d69a)` (23 call sites) and switches modes by setting `color-scheme` on `html[data-theme]`. `light-dark()` resolves off `color-scheme`, so mode switching costs no token duplication.
- **Tailwind's theme resolves on the root element.** `input.css`'s `@theme` block maps `--color-accent: var(--accent)`, which Tailwind emits on `:root`. `--color-accent` therefore computes against whatever `--accent` is *on `<html>`*.
- **The component library has its own color system.** `assets/dx-components-theme.css` (vendored) defines a grayscale ramp — `--primary-color-*`, `--secondary-color-*`, plus semantic highlight colors — using the `var(--dark, X) var(--light, Y)` toggle idiom, driven by `--dark`/`--light` set to `initial`/empty on `html[data-theme]` and by `prefers-color-scheme` media queries on `:root`. Across the twelve component stylesheets there are ~150 references to this ramp against 6 to the app's semantic tokens. `--focused-border-color` is a hardcoded blue in both modes.
- **`assets/tailwind.css` is generated and committed** so Rust builds never require Node. `dx serve` does not regenerate it.
- **`src/migration_guards.rs` asserts exact raw-control counts** per file via `RAW_CONTROL_BUDGETS`; `components/compositions/mod.rs` is budgeted at exactly 3 raw `button {`. A count that is too high *or too low* fails the test.
- **Verification is partly blind.** Authenticated screens require a login this session cannot perform, so contrast and palette coverage must be checkable without one.

## Goals / Non-Goals

**Goals:**

- Add the palette axis without duplicating the mode axis — N palettes should cost N token blocks, not 2N.
- Make one token edit reach both application chrome and shared controls.
- Keep the vendored component theme file unmodified so a library upgrade replaces it cleanly.
- Make the contrast floor mechanically checkable rather than a review promise.

**Non-Goals:**

- No runtime theme editor or user-defined palettes; the four are compiled in.
- No server-side or per-Tenant palette persistence — device-local only, so no API, contract, or database change.
- No redesign of Realm or management screens; they change only insofar as re-pointing the ramp recolors their controls.

## Decisions

### 1. Palette as an attribute layer over the existing `light-dark()` tokens

Add `html[data-palette="<name>"]` blocks that redeclare the same token names, each still using `light-dark()`:

```css
:root { --accent: light-dark(#176b46, #62d69a); }              /* Emerald, default */
html[data-palette="indigo"] { --accent: light-dark(#4b4bd6, #9d9dfb); }
```

`html` *is* `:root`, so `html[data-palette=…]` (specificity 0,1,1) beats bare `:root` (0,1,0) on the same element, and `color-scheme` continues to drive light/dark inside each palette.

*Why over the alternatives:* replacing `light-dark()` with explicit `[data-theme]` blocks per palette would mean 2N token blocks, would have to reimplement the OS-preference fallback the spec requires (`light-dark()` gets it free from `color-scheme`), and would touch all 23 existing call sites. A CSS-variable indirection layer (`--accent: var(--palette-accent)`) adds a level without removing the need for per-palette blocks.

**The attribute must live on `<html>`, the same element as `data-theme`.** Tailwind emits `--color-accent: var(--accent)` on `:root`; if `data-palette` sat on `<body>` or a wrapper, every Tailwind utility (`bg-accent`, `text-accent-strong`) would keep resolving the default palette while raw `var(--accent)` usages switched — a half-recolored UI resembling a caching bug.

### 2. Re-point the vendored ramp from `main.css`, not by editing the vendored file

Redefine the ramp's variables in `main.css` (loaded after the vendored file) in terms of the semantic tokens:

```css
:root {
  --primary-color-5: var(--surface-muted);
  --secondary-color-4: var(--text);
  --focused-border-color: var(--focus);
  /* …the rest of the ramp mapped onto surface/text/border tokens */
}
```

Because the ramp variables are consumed by the component stylesheets but *defined* only in the vendored `:root` block, redefining them later in the cascade re-points every control without touching the twelve component stylesheets or the vendored file. Each palette's neutrals then flow into controls automatically, since the overrides reference tokens the palette blocks already redeclare.

*Why over the alternatives:* editing `dx-components-theme.css` directly would be overwritten on library upgrade and the file's header explicitly presents it as a drop-in. Rewriting the twelve component stylesheets to use semantic tokens is a far larger diff, fights the `css_module` boundary, and would have to be redone per component added.

**Constraint discovered during implementation — the bridge must live inside the file's single existing `:root` block, not a second one.** The Dioxus asset pipeline minifies CSS through Lightning CSS, which drops a duplicate `:root` rule: written as its own block, the entire bridge vanished from the built asset while the palette blocks survived. The failure is silent and survives every check short of loading the built asset in a browser — palettes still switched, but no control followed them, and all unit tests passed. `bridge_lives_in_the_single_root_block` now asserts there is exactly one `:root` block and that the bridge properties are inside it. (The same pass also rewrites `light-dark()` into its own `var(--lightningcss-light, …) var(--lightningcss-dark, …)` idiom, which is equivalent and needs no action.)

The ramp is grayscale, so mapping it onto palette *neutrals* — not the accent — is what keeps controls looking like controls; only `--focused-border-color` and genuinely accent-carrying states adopt `--accent`. This also resolves the existing blue-focus-ring-versus-green-focus-token inconsistency as a side effect.

### 3. Bootstrap both axes in one pre-paint script

`THEME_BOOTSTRAP_SCRIPT` already applies `data-theme` from `localStorage` before first paint. It gains the palette read from `auth360-palette`, validated against the supported list, defaulting to Emerald on anything unrecognized — matching the repo's fail-closed convention and satisfying the spec's "unrecognized palette" and "before first paint" scenarios. Both reads stay inside the existing `try`/`catch`, so a `localStorage` denial degrades to defaults rather than throwing.

SSR cannot know either value (no request-time user preference is transmitted), so the server renders default-palette markup and the pre-paint script corrects it — the same contract mode already has.

### 4. Palette picker built from the shared `Select`

The picker sits beside `ThemeToggle` in the top bar. `ThemeToggle` is a 2-state flip; a 4-state picker is a different control.

**Revised during implementation, at the user's request:** the picker is a dropdown showing each palette as three overlapping colour discs, not a row of always-visible buttons. It uses the shared `Select` wrapper rather than a native `select` — `SelectOption` renders arbitrary children, so the discs can live inside each option, which a native `<option>` could not do. This keeps the repo's component-reuse rule intact and adds no raw control, so `RAW_CONTROL_BUDGETS` for `components/compositions/mod.rs` stays at exactly 3.

Two consequences worth recording:

- The shared `Select`'s trigger renders only the selected option's *text*, and its classes are content-hashed per build, so they cannot be targeted from `main.css`. The active palette's discs are therefore rendered as a sibling of the trigger inside `.palette-picker`, which keeps the colours visible while the list is closed without forking the shared component.
- The discs must restate each palette's literals rather than read `var(--accent)`, because every disc has to show *its own* palette while a different one is active. `swatches_match_palette_accents` asserts each disc still equals the token it stands for.

Like the toggle, selection writes the DOM attribute and `localStorage` from a small script, so it stays correct whether or not the bootstrap already ran.

### 5. Contrast verified as a checked-in test, not by eye

Encode each palette's foreground/background pairs and assert the WCAG 2.1 relative-luminance ratio in a Rust unit test in the UI crate's `server` feature. This runs in the existing `cargo test -p auth360-ui --no-default-features --features server` CI step, needs no browser or login, and turns the spec's contrast requirement into a build failure. `main.css` already carries a hand-patched 3.52:1 tab-label regression, so this is a demonstrated failure mode, not a hypothetical one.

The token values must therefore be readable from Rust. Palette values will be declared in one Rust table that the test consumes, with `main.css` as the rendering surface; a mismatch between the two is itself asserted by parsing the CSS block, so the test cannot silently drift from what ships.

### 6. `/console` dashboard reuses existing resources

The dashboard composes data already exposed to the UI — the deployment mode and the administrator's Tenant list — through the existing server-function BFF, and renders through the shared `LoadingTable`/`ErrorState` compositions the spec's loading and error scenarios name. It introduces no new API endpoint; if a needed field is not already served, the fallback is to render what is available rather than to add an API surface in this change.

## Risks / Trade-offs

- **Re-pointing the ramp recolors every screen at once, including screens unverifiable without a login.** → The mapping targets neutrals, so the change is largely hue-neutral in the default palette; the default palette's rendering should be compared against a screenshot taken before the change. Ask the user to sign in so authenticated screens can be checked before the change is called done.
- **A palette can look correct and still fail contrast in one mode.** → Decision 5's test covers both modes for every palette; it is written before the palettes are finalized so a failing candidate is corrected rather than shipped.
- **Adding a name to `@theme` without regenerating `assets/tailwind.css` produces utilities that do not exist at runtime while `cargo test` passes clean.** → Prefer adding no new `@theme` names: palettes redeclare existing token names, so the existing mapping continues to work untouched. If a name is unavoidable, regenerating via the Node CLI is an explicit task step.
- **Four palettes multiply visual review surface by four.** → Mitigated by the contrast test and by palettes differing only in token values, never in structure, so there is one code path to review regardless of N.
- **Specificity collisions if any later rule sets these tokens on `html` with equal specificity.** → All palette blocks use the single, consistent `html[data-palette=…]` form and live in one contiguous, commented section of `main.css`.

## Migration Plan

Purely additive and device-local. With no stored palette, `html[data-palette]` is absent, bare `:root` applies, and the console renders exactly as today — so the change is safe to ship without coordination and needs no data migration. Rollback is reverting the CSS and component changes; stored `auth360-palette` values in browsers become inert, ignored by the reverted bootstrap script.

## Open Questions

None that affect the specs, approach, or task breakdown. The exact hex values per palette are settled by the contrast test in Decision 5 — a candidate that fails is adjusted, which changes no requirement and no task.
