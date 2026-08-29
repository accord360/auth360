//! Theme axes: a light/dark **mode** and a named **palette**, selected independently.
//!
//! Mode is carried by `html[data-theme]` and resolved through `color-scheme`, so every
//! `light-dark()` token in `assets/main.css` switches without duplicating a block. Palette is
//! carried by `html[data-palette]`: because `html` *is* `:root`, an attribute block outranks the
//! bare `:root` defaults on the same element, so a palette redeclares the same token names and
//! every existing `light-dark()` call site keeps working unchanged.
//!
//! Only the palette *identities* live here as ordinary items - they are what the picker renders.
//! The full colour table is `#[cfg(test)]` because nothing outside the tests reads it, and an
//! unreferenced `const` would trip `dead_code` under `-D warnings` in the wasm clippy step (the
//! same reason `migration_guards.rs` is test-gated).

/// A selectable palette. `slug` is the `html[data-palette]` value and the persisted
/// `localStorage` value; `label` is what the picker shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PaletteId {
    pub slug: &'static str,
    pub label: &'static str,
}

/// Every palette the console offers, in picker order. The first entry is the default.
pub const PALETTES: &[PaletteId] = &[
    PaletteId {
        slug: "emerald",
        label: "Emerald",
    },
    PaletteId {
        slug: "indigo",
        label: "Indigo",
    },
    PaletteId {
        slug: "amber",
        label: "Amber",
    },
    PaletteId {
        slug: "slate",
        label: "Slate",
    },
];

/// Applied when no palette is stored, or when the stored value names no known palette.
pub const DEFAULT_PALETTE: &str = "emerald";

// The `localStorage` keys (`auth360-theme`, `auth360-palette`) live only in the browser scripts
// in `components/compositions/mod.rs`, which cannot call into Rust; `bootstrap_script_lists_every_palette`
// keeps that script's palette list honest.

#[cfg(test)]
mod palette_contract {
    use super::*;

    /// One palette's value for a single token, in both modes.
    struct Token {
        name: &'static str,
        light: &'static str,
        dark: &'static str,
    }

    struct Palette {
        slug: &'static str,
        tokens: &'static [Token],
    }

    macro_rules! palette {
        ($slug:literal, $( $name:literal : $light:literal / $dark:literal ),* $(,)?) => {
            Palette {
                slug: $slug,
                tokens: &[ $( Token { name: $name, light: $light, dark: $dark } ),* ],
            }
        };
    }

    /// The source of truth for palette colours. `assets/main.css` renders these, and
    /// `css_matches_table` asserts the two never drift.
    fn palettes() -> Vec<Palette> {
        vec![
            palette!(
                "emerald",
                "bg": "#f5f7f6" / "#101412",
                "surface": "#ffffff" / "#171c19",
                "surface-raised": "#ffffff" / "#1d231f",
                "surface-muted": "#eef2ef" / "#202722",
                "border": "#d9e0dc" / "#303a34",
                "border-strong": "#bdc8c1" / "#46534b",
                "text": "#18211c" / "#edf3ef",
                "text-muted": "#5f6d65" / "#a9b6ae",
                "accent": "#176b46" / "#62d69a",
                "accent-strong": "#0f5135" / "#8ce8b7",
                "accent-soft": "#e2f3ea" / "#173728",
                "focus": "#176b46" / "#79dfa8",
            ),
            palette!(
                "indigo",
                "bg": "#f5f6fa" / "#0f1016",
                "surface": "#ffffff" / "#161720",
                "surface-raised": "#ffffff" / "#1c1e2a",
                "surface-muted": "#eeeff7" / "#20222f",
                "border": "#d9dcea" / "#2f3244",
                "border-strong": "#bdc2d8" / "#454a63",
                "text": "#1a1c2b" / "#eeeff7",
                "text-muted": "#5f6478" / "#a9aec6",
                "accent": "#4b4bd6" / "#9d9dfb",
                "accent-strong": "#3a3aad" / "#c0c0ff",
                "accent-soft": "#e6e6fa" / "#22224a",
                "focus": "#4b4bd6" / "#b0b0ff",
            ),
            palette!(
                "amber",
                "bg": "#faf7f2" / "#151109",
                "surface": "#ffffff" / "#1c1710",
                "surface-raised": "#ffffff" / "#231d14",
                "surface-muted": "#f5efe4" / "#272016",
                "border": "#e6dcc9" / "#3a3122",
                "border-strong": "#cfc0a4" / "#544733",
                "text": "#231b0d" / "#f5efe4",
                "text-muted": "#6b5c40" / "#c0b294",
                "accent": "#9a5b06" / "#f0b355",
                "accent-strong": "#6f4104" / "#f7cd8c",
                "accent-soft": "#fbeed5" / "#3a2a10",
                "focus": "#9a5b06" / "#f5c47a",
            ),
            palette!(
                "slate",
                "bg": "#f4f6f8" / "#0e1116",
                "surface": "#ffffff" / "#151a21",
                "surface-raised": "#ffffff" / "#1b212a",
                "surface-muted": "#eceff3" / "#1f252e",
                "border": "#d6dce4" / "#2e3641",
                "border-strong": "#b7c1cd" / "#44505f",
                "text": "#161c24" / "#eceff3",
                "text-muted": "#5b6675" / "#a6b1c0",
                "accent": "#47566b" / "#9fb0c8",
                "accent-strong": "#2f3b4c" / "#c3cfe0",
                "accent-soft": "#e6eaf0" / "#232c38",
                "focus": "#47566b" / "#b0bed4",
            ),
        ]
    }

    fn token<'a>(palette: &'a Palette, name: &str) -> &'a Token {
        palette
            .tokens
            .iter()
            .find(|token| token.name == name)
            .unwrap_or_else(|| panic!("palette `{}` defines `--{name}`", palette.slug))
    }

    fn value<'a>(palette: &'a Palette, name: &str, mode: Mode) -> &'a str {
        let token = token(palette, name);
        match mode {
            Mode::Light => token.light,
            Mode::Dark => token.dark,
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Mode {
        Light,
        Dark,
    }

    impl Mode {
        fn label(self) -> &'static str {
            match self {
                Mode::Light => "light",
                Mode::Dark => "dark",
            }
        }
    }

    const MODES: [Mode; 2] = [Mode::Light, Mode::Dark];

    fn parse_hex(value: &str) -> (f64, f64, f64) {
        let digits = value.strip_prefix('#').unwrap_or_else(|| {
            panic!("colour `{value}` is a hex literal");
        });
        assert_eq!(digits.len(), 6, "colour `{value}` is 6 hex digits");
        let channel = |start: usize| {
            u8::from_str_radix(&digits[start..start + 2], 16)
                .unwrap_or_else(|_| panic!("colour `{value}` is valid hex")) as f64
                / 255.0
        };
        (channel(0), channel(2), channel(4))
    }

    /// WCAG 2.1 relative luminance.
    fn luminance(value: &str) -> f64 {
        let linear = |channel: f64| {
            if channel <= 0.03928 {
                channel / 12.92
            } else {
                ((channel + 0.055) / 1.055).powf(2.4)
            }
        };
        let (r, g, b) = parse_hex(value);
        0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    }

    /// WCAG 2.1 contrast ratio, always >= 1.0.
    fn contrast(a: &str, b: &str) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        let (lighter, darker) = if a >= b { (a, b) } else { (b, a) };
        (lighter + 0.05) / (darker + 0.05)
    }

    /// Text pairs that must clear WCAG AA for normal text in every palette and mode.
    ///
    /// `text on surface-muted` and `surface on accent` are the pairs the component-ramp override
    /// in `main.css` creates: a secondary control draws `--secondary-color-4` (text) on
    /// `--primary-color-5` (surface-muted), and a primary control draws `--primary-color`
    /// (surface) on `--secondary-color-2` (accent).
    const AA_TEXT_PAIRS: &[(&str, &str)] = &[
        ("text", "bg"),
        ("text", "surface"),
        ("text-muted", "surface"),
        ("text-muted", "bg"),
        ("accent", "surface"),
        ("text", "surface-muted"),
        ("surface", "accent"),
    ];

    const AA_NORMAL_TEXT: f64 = 4.5;

    #[test]
    fn contrast_helper_matches_known_ratios() {
        // The two anchors of the WCAG scale.
        assert!((contrast("#000000", "#ffffff") - 21.0).abs() < 0.01);
        assert!((contrast("#ffffff", "#ffffff") - 1.0).abs() < 0.01);
        // Order must not matter.
        assert!((contrast("#000000", "#ffffff") - contrast("#ffffff", "#000000")).abs() < 1e-9);
        // `#767676` on white is the canonical AA boundary grey, just clearing 4.5:1.
        let boundary = contrast("#767676", "#ffffff");
        assert!(
            (4.5..4.6).contains(&boundary),
            "expected the canonical ~4.54:1 boundary, measured {boundary:.2}"
        );
        // The class of regression `main.css` documents for inactive tab labels: the vendored
        // theme's own muted grey (`--secondary-color-5`, light `#848484`) on white is lighter
        // than that boundary and fails AA, which is why the console overrides it.
        let regression = contrast("#848484", "#ffffff");
        assert!(regression < AA_NORMAL_TEXT);
        assert!(regression < boundary);
    }

    #[test]
    fn every_palette_and_mode_meets_aa_for_text() {
        let palettes = palettes();
        let mut failures = Vec::new();
        for palette in &palettes {
            for mode in MODES {
                for (foreground, background) in AA_TEXT_PAIRS {
                    let ratio = contrast(
                        value(palette, foreground, mode),
                        value(palette, background, mode),
                    );
                    if ratio < AA_NORMAL_TEXT {
                        failures.push(format!(
                            "{} / {}: --{foreground} ({}) on --{background} ({}) = {ratio:.2}:1, below AA {AA_NORMAL_TEXT}",
                            palette.slug,
                            mode.label(),
                            value(palette, foreground, mode),
                            value(palette, background, mode),
                        ));
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "contrast failures:\n{}",
            failures.join("\n")
        );
    }

    /// `--danger`/`--warning`/`--success` are deliberately shared across every palette - a
    /// validation error, a "needs attention" state, or "done" should read as red/amber/green
    /// regardless of the chosen accent, not shift hue with it. Because they are outside the
    /// per-palette blocks, `AA_TEXT_PAIRS` above never exercises them, even though `.error-text`,
    /// `.status[data-tone]`, `.alert[data-tone]` and the checklist status icons all use them as
    /// foreground text/icon colour. Check the values `main.css`'s bare `:root` actually holds, in
    /// both modes, against every surface they are rendered on.
    #[test]
    fn danger_warning_and_success_meet_aa_as_text_in_both_modes() {
        let root = parse_block(MAIN_CSS, ":root {");
        let get = |name: &str, mode: Mode| {
            let (_, light, dark) = root
                .iter()
                .find(|(n, _, _)| n == name)
                .unwrap_or_else(|| panic!(":root declares `--{name}`"));
            match mode {
                Mode::Light => light.clone(),
                Mode::Dark => dark.clone(),
            }
        };
        let mut failures = Vec::new();
        for mode in MODES {
            let surface = get("surface", mode);
            for (fg, bg, bg_name) in [
                ("danger", surface.clone(), "surface"),
                ("danger", get("danger-soft", mode), "danger-soft"),
                ("warning", surface.clone(), "surface"),
                ("warning", get("warning-soft", mode), "warning-soft"),
                // `--success` powers the checklist's "complete" icon and label; it is deliberately
                // fixed like danger/warning, not per-palette (see `assets/main.css`).
                ("success", surface, "surface"),
                ("success", get("success-soft", mode), "success-soft"),
            ] {
                let ratio = contrast(&get(fg, mode), &bg);
                if ratio < AA_NORMAL_TEXT {
                    failures.push(format!(
                        "{}: --{fg} ({}) on --{bg_name} ({bg}) = {ratio:.2}:1, below AA {AA_NORMAL_TEXT}",
                        mode.label(),
                        get(fg, mode),
                    ));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "contrast failures:\n{}",
            failures.join("\n")
        );
    }

    /// Borders here are decorative separators, not the sole means of identifying a control, so
    /// they are held to a visible-separation floor rather than the 1.4.11 3:1 boundary rule.
    /// Every control also carries its own surface fill, which is what distinguishes it.
    #[test]
    fn borders_are_visibly_separated_from_their_surface() {
        let palettes = palettes();
        for palette in &palettes {
            for mode in MODES {
                for (border, surface) in [("border", "surface"), ("border-strong", "surface")] {
                    let ratio =
                        contrast(value(palette, border, mode), value(palette, surface, mode));
                    assert!(
                        ratio >= 1.12,
                        "{} / {}: --{border} is indistinguishable from --{surface} ({ratio:.2}:1)",
                        palette.slug,
                        mode.label(),
                    );
                }
            }
        }
    }

    #[test]
    fn palette_ids_and_colour_table_agree() {
        let palettes = palettes();
        assert_eq!(
            palettes.len(),
            PALETTES.len(),
            "every advertised palette has a colour definition"
        );
        for id in PALETTES {
            assert!(
                palettes.iter().any(|palette| palette.slug == id.slug),
                "palette `{}` is offered but has no colour definition",
                id.slug
            );
        }
        assert_eq!(
            PALETTES[0].slug, DEFAULT_PALETTE,
            "the first palette is the default"
        );
    }

    #[test]
    fn every_palette_defines_the_same_tokens() {
        let palettes = palettes();
        let expected: Vec<&str> = palettes[0].tokens.iter().map(|token| token.name).collect();
        for palette in &palettes {
            let actual: Vec<&str> = palette.tokens.iter().map(|token| token.name).collect();
            assert_eq!(
                actual, expected,
                "palette `{}` must define the same tokens, in the same order, as `{}`",
                palette.slug, palettes[0].slug
            );
        }
    }

    const MAIN_CSS: &str = include_str!("../assets/main.css");

    /// Pulls `--name: light-dark(#light, #dark);` declarations out of one CSS block.
    fn parse_block(source: &str, selector: &str) -> Vec<(String, String, String)> {
        let start = source
            .find(selector)
            .unwrap_or_else(|| panic!("`{selector}` block exists in main.css"));
        let body_start = source[start..]
            .find('{')
            .map(|offset| start + offset + 1)
            .expect("block opens");
        let body_end = source[body_start..]
            .find('}')
            .map(|offset| body_start + offset)
            .expect("block closes");
        let mut declarations = Vec::new();
        for line in source[body_start..body_end].lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix("--") else {
                continue;
            };
            let Some((name, value)) = rest.split_once(':') else {
                continue;
            };
            let value = value.trim().trim_end_matches(';').trim();
            let Some(inner) = value
                .strip_prefix("light-dark(")
                .and_then(|value| value.strip_suffix(')'))
            else {
                continue;
            };
            let Some((light, dark)) = inner.split_once(',') else {
                continue;
            };
            declarations.push((
                name.trim().to_string(),
                light.trim().to_string(),
                dark.trim().to_string(),
            ));
        }
        declarations
    }

    /// The default palette is carried by the bare `:root` block; the rest each get an attribute
    /// block. See `emerald_has_no_attribute_block` for why the default must not have both.
    fn selector_for(slug: &str) -> String {
        if slug == DEFAULT_PALETTE {
            ":root {".to_string()
        } else {
            format!("html[data-palette=\"{slug}\"]")
        }
    }

    /// The Rust table and `assets/main.css` must agree, so a value edited in one place fails the
    /// build rather than silently shipping a palette the contrast test never measured. Every
    /// palette is covered, the default included, so none can escape the contrast audit.
    #[test]
    fn css_matches_table() {
        let palettes = palettes();
        let mut seen = 0;
        for palette in &palettes {
            let selector = selector_for(palette.slug);
            let declared = parse_block(MAIN_CSS, &selector);
            assert!(
                !declared.is_empty(),
                "`{selector}` declares no light-dark() tokens"
            );
            for token in palette.tokens {
                let found = declared
                    .iter()
                    .find(|(name, _, _)| name == token.name)
                    .unwrap_or_else(|| {
                        panic!("`{selector}` declares `--{}`", token.name);
                    });
                assert_eq!(
                    (found.1.as_str(), found.2.as_str()),
                    (token.light, token.dark),
                    "`{selector}` `--{}` disagrees with the Rust palette table",
                    token.name
                );
            }
            if palette.slug != DEFAULT_PALETTE {
                // `:root` legitimately carries spacing, radii, and the component bridge too, so
                // only the attribute blocks are held to an exact token list.
                assert_eq!(
                    declared.len(),
                    palette.tokens.len(),
                    "`{selector}` declares tokens the Rust table does not list"
                );
            }
            seen += 1;
        }
        assert_eq!(
            seen,
            PALETTES.len(),
            "every palette must be checked; none may escape the parity test"
        );
    }

    /// Each picker disc must show its own palette's colours whatever palette is currently
    /// active, so the disc rules restate the literals instead of reading `var(--accent)`.
    /// Assert every disc stays equal to the token it stands for.
    #[test]
    fn swatches_match_palette_accents() {
        for palette in &palettes() {
            for (tone, token_name) in [
                ("accent", "accent"),
                ("strong", "accent-strong"),
                ("muted", "surface-muted"),
            ] {
                let expected_token = token(palette, token_name);
                let rule = format!(
                    ".palette-orb[data-swatch=\"{}\"][data-tone=\"{tone}\"]",
                    palette.slug
                );
                let start = MAIN_CSS
                    .find(&rule)
                    .unwrap_or_else(|| panic!("`{rule}` exists in main.css"));
                let end = MAIN_CSS[start..]
                    .find('}')
                    .map(|offset| start + offset)
                    .expect("disc rule closes");
                let expected = format!(
                    "light-dark({}, {})",
                    expected_token.light, expected_token.dark
                );
                assert!(
                    MAIN_CSS[start..end].contains(&expected),
                    "`{rule}` must paint `{expected}` to match `--{token_name}`"
                );
            }
        }
    }

    const BRIDGE_CSS: &str = include_str!("../assets/component-bridge.css");

    /// The component bridge must stay in its own stylesheet. Three in-file placements were each
    /// destroyed by the asset pipeline while the source CSS stayed valid and every Rust test
    /// passed - only the built asset was wrong:
    ///
    /// 1. A second plain `:root` block was merged away; the whole bridge vanished, so palettes
    ///    switched but no control followed them.
    /// 2. Folded into `main.css`'s `:root`, the pipeline transpiled that block's `light-dark()`
    ///    values and dropped them, deleting `--bg`, `--surface`, `--sidebar-width`, the spacing
    ///    scale and the radii - collapsing the console's sidebar grid.
    /// 3. An `html:root` rule was simplified back to `:root`, then dropped as in (1).
    #[test]
    fn bridge_is_its_own_stylesheet() {
        // main.css keeps exactly one `:root`, holding the tokens only it carries...
        let root_blocks =
            MAIN_CSS.matches("\n:root {").count() + usize::from(MAIN_CSS.starts_with(":root {"));
        assert_eq!(root_blocks, 1, "main.css must declare exactly one `:root`");
        for property in ["--sidebar-width:", "--space-4:", "--radius-lg:", "--bg:"] {
            assert!(
                MAIN_CSS.contains(property),
                "`{property}` must remain declared in main.css"
            );
        }
        // ...and must never take the bridge back, in any form.
        assert!(
            !MAIN_CSS.contains("--primary-color") && !MAIN_CSS.contains("--secondary-color"),
            "the component ramp must not be declared in main.css; it belongs in \
             assets/component-bridge.css, which explains why"
        );
        assert!(!MAIN_CSS.contains("html:root"));

        for property in [
            "--primary-color:",
            "--primary-color-5:",
            "--primary-color-7:",
            "--secondary-color-2:",
            "--secondary-color-4:",
            "--secondary-color-5:",
            "--focused-border-color:",
        ] {
            assert!(
                BRIDGE_CSS.contains(property),
                "`{property}` must be declared in the bridge stylesheet, or the vendored \
                 component ramp keeps its own colours and palettes never reach the controls"
            );
        }
        // The bridge must resolve through the semantic tokens, never restate a literal.
        assert!(BRIDGE_CSS.contains("--focused-border-color: var(--focus);"));
        assert!(BRIDGE_CSS.contains("--secondary-color-2: var(--accent);"));
        let body = &BRIDGE_CSS[BRIDGE_CSS.find(":root {").expect("bridge declares :root")..];
        assert!(
            !body.contains("light-dark("),
            "the bridge rule must hold only plain var() references; mixing in light-dark() is \
             what made the pipeline drop declarations"
        );

        // It is useless unless it is actually loaded, after both stylesheets it overrides.
        const MAIN_RS: &str = include_str!("main.rs");
        let order = |needle: &str| {
            MAIN_RS
                .find(needle)
                .unwrap_or_else(|| panic!("{needle} loaded"))
        };
        assert!(
            order("/assets/dx-components-theme.css") < order("/assets/component-bridge.css")
                && order("/assets/main.css") < order("/assets/component-bridge.css"),
            "component-bridge.css must be loaded after dx-components-theme.css and main.css"
        );
    }

    /// The default palette must live ONLY in `:root`, never also in its own attribute block.
    ///
    /// With both, the two rules carry byte-identical declaration lists, and the asset pipeline
    /// (Lightning CSS) resolves that redundancy by deleting the entire `:root` token set - which
    /// also carries `--sidebar-width`, the spacing scale, and the radii. The console's sidebar
    /// grid then collapses to a single column. Every Rust test still passed while that shipped,
    /// because the source CSS was perfectly valid; only the built asset was wrong.
    #[test]
    fn emerald_has_no_attribute_block() {
        let duplicate = format!("html[data-palette=\"{DEFAULT_PALETTE}\"]");
        assert!(
            !MAIN_CSS.contains(&duplicate),
            "`{duplicate}` must not exist: the default palette lives in `:root` alone, or the \
             asset pipeline drops `:root` entirely and the sidebar grid collapses"
        );
        // The tokens `:root` uniquely carries - the ones lost when that happened.
        for property in ["--sidebar-width:", "--space-4:", "--radius-lg:"] {
            assert!(
                MAIN_CSS.contains(property),
                "`{property}` must remain declared in `:root`"
            );
        }
    }

    /// The sidebar's brand block and the main pane's topbar sit in different grid columns, but
    /// their bottom borders must read as one continuous horizontal rule. They only line up if
    /// both take their height from `--topbar-height` and the sidebar contributes no top padding
    /// above the brand - otherwise the two borders drift a few pixels apart.
    #[test]
    fn sidebar_header_and_topbar_share_one_height() {
        assert!(
            MAIN_CSS.contains("--topbar-height:"),
            "`--topbar-height` must be declared"
        );
        for rule in [".brand {", ".app-sidebar .brand {", ".topbar {"] {
            let start = MAIN_CSS
                .find(rule)
                .unwrap_or_else(|| panic!("`{rule}` exists in main.css"));
            let end = MAIN_CSS[start..]
                .find('}')
                .map(|offset| start + offset)
                .expect("rule closes");
            let body = &MAIN_CSS[start..end];
            assert!(
                body.contains("var(--topbar-height)"),
                "`{rule}` must size itself from `var(--topbar-height)`, not a hard-coded value, \
                 or the sidebar and topbar borders stop lining up"
            );
        }
        // The brand is full-bleed and defines the sidebar's header band itself.
        let start = MAIN_CSS
            .find(".app-sidebar {")
            .expect(".app-sidebar exists");
        let end = MAIN_CSS[start..]
            .find('}')
            .map(|offset| start + offset)
            .expect("rule closes");
        assert!(
            MAIN_CSS[start..end].contains("padding: 0 .85rem 1.5rem"),
            ".app-sidebar must not add top padding above the brand block"
        );
    }

    const COMPOSITIONS: &str = include_str!("components/compositions/mod.rs");

    /// The pre-paint bootstrap script cannot call into Rust, so it repeats the supported palette
    /// names as a JavaScript array. A palette added here but not there would be persisted and then
    /// silently rejected on the next load.
    #[test]
    fn bootstrap_script_lists_every_palette() {
        let expected = PALETTES
            .iter()
            .map(|palette| format!("\"{}\"", palette.slug))
            .collect::<Vec<_>>()
            .join(", ");
        let expected = format!("var supported = [{expected}];");
        assert!(
            COMPOSITIONS.contains(&expected),
            "the bootstrap script's palette list must read `{expected}`"
        );
        assert!(
            COMPOSITIONS.contains(&format!("? \"{DEFAULT_PALETTE}\" : palette")),
            "the bootstrap script must fall back to the default palette"
        );
    }

    /// The bare `:root` defaults are what renders before the bootstrap script runs and whenever
    /// no palette is stored, so they must equal the default palette exactly.
    #[test]
    fn root_defaults_match_the_default_palette() {
        let palettes = palettes();
        let default = palettes
            .iter()
            .find(|palette| palette.slug == DEFAULT_PALETTE)
            .expect("default palette is defined");
        let declared = parse_block(MAIN_CSS, ":root {");
        for token in default.tokens {
            let found = declared
                .iter()
                .find(|(name, _, _)| name == token.name)
                .unwrap_or_else(|| panic!(":root declares `--{}`", token.name));
            assert_eq!(
                (found.1.as_str(), found.2.as_str()),
                (token.light, token.dark),
                ":root `--{}` must match the `{DEFAULT_PALETTE}` palette",
                token.name
            );
        }
    }
}
