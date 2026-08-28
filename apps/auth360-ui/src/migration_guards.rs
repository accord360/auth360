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
    /// wrappers. Scope grows as each screen's raw controls are swapped for
    /// the shared wrappers; once every file listed here matches every file
    /// under `features/**/*.rs` and `components/compositions/*`, this
    /// becomes a repo-wide assertion.
    ///
    /// Scoped to raw elements only, not ad hoc CSS class names like
    /// `"panel"`/`"form-grid"` — those remain in use pending the separate
    /// hand-written-CSS-to-Tailwind-utility migration, which this change's
    /// tooling/theme/reuse work lands ahead of but does not itself complete
    /// (see proposal.md's Impact/Risk section). Two elements are deliberately
    /// left out of `RAW_CONTROL_MARKERS`:
    /// - `select {` — the shared `Select` wrapper is a `dioxus-primitives`
    ///   custom listbox with an `Option<T>`-controlled value and generic
    ///   `SelectOption<T>` children, not a drop-in for native `<select>`'s
    ///   string-keyed `value`/`onchange`/`<option>` model (every current
    ///   usage encodes "no selection" as an empty-string option, which the
    ///   primitive models as `None`). Converting needs a real per-form
    ///   redesign with interaction testing this change didn't have a live
    ///   browser available to do, so it's out of scope here.
    /// - bare `input {` — checkboxes/radios have no wrapper in this codebase
    ///   (no `Checkbox` component), so they legitimately stay raw HTML; only
    ///   `input { class: "text-input"` (the ad hoc raw text/number field the
    ///   `Input` wrapper replaces) is guarded, which deliberately does not
    ///   also match `select { class: "text-input" }`.
    const MIGRATED_SCREENS: &[&str] = &["features/realm/overview.rs"];

    const RAW_CONTROL_MARKERS: &[&str] = &["button {", "input { class: \"text-input"];

    #[test]
    fn migrated_screens_no_longer_use_raw_form_controls() {
        for relative in MIGRATED_SCREENS {
            let path = crate_src_dir().join(relative);
            let contents = fs::read_to_string(&path)
                .unwrap_or_else(|_| panic!("{relative} exists under src/"));
            for marker in RAW_CONTROL_MARKERS {
                assert!(
                    !contents.contains(marker),
                    "{relative} still contains raw control {marker:?}; migrated screens must use the shared Button/Select/Input wrappers"
                );
            }
        }
    }
}
