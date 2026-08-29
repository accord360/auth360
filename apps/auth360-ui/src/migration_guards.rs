//! Repo-wide source-scan invariants for the Tailwind/component-reuse migration
//! (`openspec/changes/adopt-tailwind-and-dioxus-components`). These are
//! `#[cfg(test)]`-only checks over `rsx!` source text, following the same
//! source-assertion convention used elsewhere in this crate (e.g.
//! `api::identity`'s `the_ui_crate_manifest_never_depends_on_the_api_crate`).

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    fn crate_src_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")
    }

    fn every_rust_file(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("src directory is readable") {
            let entry = entry.expect("directory entry is readable");
            let path = entry.path();
            if path.is_dir() {
                every_rust_file(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    /// Files allowed to contain a raw `svg {` element in `rsx!` markup. Empty
    /// today: a source audit confirms icon usage is already fully on
    /// `dioxus-icons` (see `components/badge`, `components/input`,
    /// `components/select`, `components/pagination`,
    /// `components/compositions`, `auth::server`), so this test guards that
    /// invariant going forward rather than tightening incrementally toward
    /// it. Add a file here only for a genuinely custom brand asset with no
    /// icon-set equivalent, and prefer a raster `asset!()` (as `ProductMark`
    /// already uses for `lock.png`) over inline SVG when possible.
    /// `migration_guards.rs` itself is excluded: it contains the literal search
    /// string `"svg {"` as test infrastructure, not as `rsx!` markup.
    const RAW_SVG_ALLOW_LIST: &[&str] = &["migration_guards.rs"];

    #[test]
    fn no_raw_svg_elements_outside_the_allow_list() {
        let mut files = Vec::new();
        every_rust_file(&crate_src_dir(), &mut files);
        let mut offenders = Vec::new();
        for path in files {
            let relative = path
                .strip_prefix(crate_src_dir())
                .expect("file is under src")
                .to_string_lossy()
                .replace('\\', "/");
            if RAW_SVG_ALLOW_LIST.contains(&relative.as_str()) {
                continue;
            }
            let contents = fs::read_to_string(&path).expect("source file is valid UTF-8");
            if contents.contains("svg {") {
                offenders.push(relative);
            }
        }
        assert!(
            offenders.is_empty(),
            "raw `svg {{ ... }}` elements found outside the allow-list (use dioxus-icons instead): {offenders:?}"
        );
    }

    /// Raw form-control elements that the component-reuse migration
    /// (`openspec` Task 3.2/4.x) replaces with the `src/components/*`
    /// wrappers. This is now a repo-wide assertion over every file under
    /// `features/**/*.rs` and `components/compositions/*` (Decision 4's
    /// stated end state), not a per-file allow-list: any file not named
    /// below must contain zero raw-button and zero raw-text-input markers.
    ///
    /// Scoped to raw elements only, not ad hoc CSS class names like
    /// `"panel"`/`"form-grid"` — the separate hand-written-CSS-to-Tailwind-
    /// utility migration inlines those directly to Tailwind utility strings
    /// per screen rather than leaving a class name to guard.
    ///
    /// `select {` and raw checkbox/radio `input`s are now guarded the same way `button {` is
    /// (`harden-console-controls-and-feedback`): the shared `Select` wrapper (`dioxus-primitives`
    /// custom listbox, `Option<T>`-controlled) and `Checkbox` wrapper (`dioxus-primitives`
    /// checkbox) are both proven in production, so the earlier "needs a real per-form redesign
    /// with live interaction testing we didn't have a browser for" carve-out no longer applies.
    /// `select {` is counted as a literal source-text marker, same as `button {`. Raw
    /// checkbox/radio inputs are counted via `r#type: "checkbox"`/`r#type: "radio"` rather than
    /// bare `input {`, because `input {` also matches inside ordinary prose strings (e.g. a test
    /// assertion message reading "...for input {hostile:?}") — the more specific marker avoids
    /// that false positive while still catching every raw checkbox/radio element.
    ///
    /// `input { class: "text-input"` remains the guarded raw-text-input marker, unrelated to the
    /// checkbox/radio count above.
    ///
    /// A nonzero `expected_raw_buttons`/`expected_raw_selects`/`expected_raw_checkboxes` is a
    /// *documented, counted* exception, not a silent gap — each entry names the specific control
    /// and why forcing it into the shared wrapper would risk a visual regression rather than
    /// being a mechanical swap:
    /// - `components/compositions/mod.rs` (3): all three are inside
    ///   `#[cfg(test)]` fixtures verifying that `ConsolePageHeader`/
    ///   `ConsolePanel`/`ConsoleActionRow` correctly render arbitrary
    ///   `Element` children — generic-HTML test markup, not production UI.
    /// - `pages/tenants/index.rs` (1): `TenantSelectionLink` (one element
    ///   that is either a `nav-link`-styled sidebar item or a primary action
    ///   button depending on props — `Button`'s box chrome and `.nav-link`'s
    ///   full-width flex-row chrome can't be cleanly combined), used only by
    ///   the Tenants list page's `TenantCard` (moved from
    ///   `features/identity_console.rs` by `restructure-ui-into-pages`).
    /// - `pages/tenants/$tenant_id/index.rs` (2): the "Create a Realm"
    ///   `action-card` clickable-card trigger (a multi-line card layout, not
    ///   a button-shaped control) and the create-Realm dialog's bespoke
    ///   absolutely-positioned `×` close button (reused verbatim across
    ///   every other screen's dialogs), both only in the Tenant overview
    ///   page (moved from `features/identity_console.rs` by
    ///   `restructure-ui-into-pages`).
    /// - `pages/tenants/$tenant_id/resource_sets.rs` (2):
    ///   `permission-chip-remove` (a small icon-× control, same reasoning as
    ///   the dialog close button) and `permission-search-result` (a
    ///   multi-line card-shaped list-row trigger, not a button-shaped
    ///   control) — both inside `ManagementPermissionPicker`, which turned
    ///   out to be exclusive to this page rather than shared (moved from
    ///   `features/management/resource_sets.rs` by
    ///   `restructure-ui-into-pages`).
    /// - `pages/signup.rs` (2): the "Resend verification" secondary button
    ///   and the "Sign up" submit button. Pre-existing, unrelated to
    ///   `restructure-ui-into-pages` — `routes.rs` (where this screen lived
    ///   before the move) was never a `migration_guards` scan root, so this
    ///   debt was invisible until the move brought it under `pages/`, which
    ///   is scanned. Left as a counted, documented gap rather than fixed
    ///   in-flight, since converting these to `Button` is unrelated
    ///   production polish outside a pure page-reorganization change.
    ///
    /// A nonzero `expected_raw_checkboxes` is the same kind of documented exception:
    /// - `features/realm/overview.rs` (1): the OAuth application-type preset-card radio group —
    ///   a 2x2 card grid where the whole multi-line card is the click target and the radio input
    ///   itself is only visually secondary, not a drop-in fit for a list/segmented `RadioGroup`
    ///   shape (`harden-console-controls-and-feedback`'s design.md, Decisions).
    struct RawControlBudget {
        file: &'static str,
        expected_raw_buttons: usize,
        expected_raw_selects: usize,
        expected_raw_checkboxes: usize,
    }

    const RAW_CONTROL_BUDGETS: &[RawControlBudget] = &[
        RawControlBudget {
            file: "components/compositions/mod.rs",
            expected_raw_buttons: 3,
            expected_raw_selects: 0,
            expected_raw_checkboxes: 0,
        },
        RawControlBudget {
            file: "pages/tenants/index.rs",
            expected_raw_buttons: 1,
            expected_raw_selects: 0,
            expected_raw_checkboxes: 0,
        },
        RawControlBudget {
            file: "pages/tenants/$tenant_id/resource_sets.rs",
            expected_raw_buttons: 2,
            expected_raw_selects: 0,
            expected_raw_checkboxes: 0,
        },
        RawControlBudget {
            file: "pages/tenants/$tenant_id/index.rs",
            expected_raw_buttons: 2,
            expected_raw_selects: 0,
            expected_raw_checkboxes: 0,
        },
        RawControlBudget {
            file: "pages/signup.rs",
            expected_raw_buttons: 2,
            expected_raw_selects: 0,
            expected_raw_checkboxes: 0,
        },
        RawControlBudget {
            file: "features/realm/overview.rs",
            expected_raw_buttons: 0,
            expected_raw_selects: 0,
            expected_raw_checkboxes: 1,
        },
    ];

    fn expected_raw_buttons_for(relative: &str) -> usize {
        RAW_CONTROL_BUDGETS
            .iter()
            .find(|budget| budget.file == relative)
            .map_or(0, |budget| budget.expected_raw_buttons)
    }

    fn expected_raw_selects_for(relative: &str) -> usize {
        RAW_CONTROL_BUDGETS
            .iter()
            .find(|budget| budget.file == relative)
            .map_or(0, |budget| budget.expected_raw_selects)
    }

    fn expected_raw_checkboxes_for(relative: &str) -> usize {
        RAW_CONTROL_BUDGETS
            .iter()
            .find(|budget| budget.file == relative)
            .map_or(0, |budget| budget.expected_raw_checkboxes)
    }

    /// Every bespoke class a screen references must actually be defined somewhere.
    ///
    /// Ten classes shipped referencing nothing: the whole `onboarding-*` checklist family, plus
    /// `chip`, `chip-list`, `field-inline`, `inline-form`, `mono`, `notice`, `realm-picker`,
    /// `realm-picker-label` and `resource-set-preview`. They rendered with no styling at all —
    /// chips fell back to plain list items, checkbox rows lost their alignment, and the one-time
    /// "copy this client secret now" callout read as ordinary paragraph text. Nothing failed,
    /// because a missing CSS rule is invisible to a compiler and to every test that does not
    /// look at the stylesheet.
    ///
    /// A class counts as defined if `assets/main.css`, the generated `assets/tailwind.css`, or a
    /// component's own `style.css` declares it. Interpolated values (`{...}`) are skipped: they
    /// are not literals and cannot be checked this way.
    #[test]
    fn bespoke_screen_classes_are_defined() {
        const MAIN_CSS: &str = include_str!("../assets/main.css");
        const TAILWIND_CSS: &str = include_str!("../assets/tailwind.css");

        fn declares(css: &str, class: &str) -> bool {
            // Match `.class` not followed by another class-name character, allowing for the
            // backslash escaping Tailwind uses for `[`, `]`, `.`, `:` and `/`.
            // Tailwind escapes every character that is not valid bare in an identifier, so
            // escape anything outside [A-Za-z0-9_-] rather than a hand-picked set. Missing just
            // `(`, `)` and `,` made this report three generated utilities as undefined.
            let escaped: String = class
                .chars()
                .flat_map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        vec![c]
                    } else {
                        vec!['\\', c]
                    }
                })
                .collect();
            for needle in [format!(".{class}"), format!(".{escaped}")] {
                let mut from = 0;
                while let Some(at) = css[from..].find(&needle) {
                    let at = from + at;
                    let after = css[at + needle.len()..].chars().next();
                    if !matches!(after, Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    {
                        return true;
                    }
                    from = at + 1;
                }
            }
            false
        }

        let component_css: String = fs::read_dir(crate_src_dir().join("components"))
            .expect("components directory")
            .filter_map(Result::ok)
            .filter_map(|entry| fs::read_to_string(entry.path().join("style.css")).ok())
            .collect();

        let mut files = Vec::new();
        every_rust_file(&crate_src_dir().join("features"), &mut files);
        every_rust_file(&crate_src_dir().join("components/compositions"), &mut files);
        every_rust_file(&crate_src_dir().join("pages"), &mut files);

        let mut undefined: Vec<String> = Vec::new();
        for path in files {
            let contents = fs::read_to_string(&path).expect("source file is valid UTF-8");
            for (index, _) in contents.match_indices("class: \"") {
                let rest = &contents[index + "class: \"".len()..];
                let Some(end) = rest.find('"') else { continue };
                let literal = &rest[..end];
                if literal.contains('{') {
                    continue; // interpolated at runtime
                }
                for class in literal.split_whitespace() {
                    if class.is_empty()
                        || declares(MAIN_CSS, class)
                        || declares(TAILWIND_CSS, class)
                        || declares(&component_css, class)
                    {
                        continue;
                    }
                    if !undefined.iter().any(|entry| entry == class) {
                        undefined.push(class.to_owned());
                    }
                }
            }
        }
        undefined.sort();
        assert!(
            undefined.is_empty(),
            "these classes are referenced by a screen but declared in no stylesheet, so they \
             render with no styling at all: {undefined:?}"
        );
    }

    /// A shared wrapper must MERGE a caller's attributes with its own, never let them be spread
    /// over its own `class`.
    ///
    /// `Input` set `class: Styles::dx_input` and then spread `..attributes`, so any caller passing
    /// `class` replaced the component's class outright. The field kept working but lost its border,
    /// background, focus ring and placeholder colour — 20 call sites across 9 screens were
    /// rendering unstyled inputs, and nothing failed. Every wrapper that accepts `attributes` must
    /// route them through `merge_attributes`.
    #[test]
    fn shared_wrappers_merge_caller_attributes_instead_of_overriding() {
        for (component, source) in [
            ("button", include_str!("components/button/component.rs")),
            ("input", include_str!("components/input/component.rs")),
            ("select", include_str!("components/select/component.rs")),
        ] {
            assert!(
                source.contains("merge_attributes"),
                "the shared `{component}` wrapper must merge caller attributes with its own"
            );
            assert!(
                !source.contains("..attributes,"),
                "the shared `{component}` wrapper must spread the MERGED attributes, not the raw \
                 caller ones - spreading raw attributes lets a caller's `class` replace the \
                 component's own and silently strip its styling"
            );
        }
    }

    #[test]
    fn migrated_screens_no_longer_use_raw_form_controls() {
        let mut files = Vec::new();
        every_rust_file(&crate_src_dir().join("features"), &mut files);
        every_rust_file(&crate_src_dir().join("components/compositions"), &mut files);
        every_rust_file(&crate_src_dir().join("pages"), &mut files);
        let mut offenders = Vec::new();
        for path in files {
            let relative = path
                .strip_prefix(crate_src_dir())
                .expect("file is under src")
                .to_string_lossy()
                .replace('\\', "/");
            let contents = fs::read_to_string(&path).expect("source file is valid UTF-8");
            let raw_buttons = contents.matches("button {").count();
            let raw_text_inputs = contents.matches("input { class: \"text-input").count();
            let raw_selects = contents.matches("select {").count();
            let raw_checkboxes = contents.matches("r#type: \"checkbox\"").count()
                + contents.matches("r#type: \"radio\"").count();
            let expected_buttons = expected_raw_buttons_for(&relative);
            let expected_selects = expected_raw_selects_for(&relative);
            let expected_checkboxes = expected_raw_checkboxes_for(&relative);
            if raw_buttons != expected_buttons {
                offenders.push(format!(
                    "{relative}: {raw_buttons} raw `button {{` (expected {expected_buttons}, see RAW_CONTROL_BUDGETS)"
                ));
            }
            if raw_text_inputs != 0 {
                offenders.push(format!(
                    "{relative}: {raw_text_inputs} raw `input {{ class: \"text-input\"` (expected 0)"
                ));
            }
            if raw_selects != expected_selects {
                offenders.push(format!(
                    "{relative}: {raw_selects} raw `select {{` (expected {expected_selects}, see RAW_CONTROL_BUDGETS)"
                ));
            }
            if raw_checkboxes != expected_checkboxes {
                offenders.push(format!(
                    "{relative}: {raw_checkboxes} raw checkbox/radio `input`s (expected {expected_checkboxes}, see RAW_CONTROL_BUDGETS)"
                ));
            }
        }
        assert!(
            offenders.is_empty(),
            "migrated screens must use the shared Button/Input wrappers: {offenders:?}"
        );
    }
}
