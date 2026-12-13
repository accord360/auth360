/** Supported palettes shared by all identity UI hosts. */
export const palettes = ["accord360", "emerald", "indigo", "amber", "slate"] as const;
/** Supported explicit color schemes. */
export const modes = ["light", "dark", "system"] as const;
export type Palette = (typeof palettes)[number];
export type ThemeMode = (typeof modes)[number];
/** Safe preference projection; storage and pre-paint application remain host-owned. */
export interface Appearance {
  mode: ThemeMode;
  palette: Palette;
}
/** Validates untrusted stored preferences without reading browser or request state. */
export function parseAppearance(value: string | undefined | null): Appearance {
  const [mode, palette, extra] = (value ?? "").split(".");
  return extra === undefined &&
    modes.includes(mode as ThemeMode) &&
    palettes.includes(palette as Palette)
    ? { mode: mode as ThemeMode, palette: palette as Palette }
    : { mode: "light", palette: "accord360" };
}

/** Public presentation preference shared by platform and product UIs on one host. */
export const appearanceCookieName = "auth360_appearance";
/** Read the shared preference first, preserving settings from previous UI versions.
 * The callback keeps HTTP/browser storage outside this presentation package.
 */
export function readAppearance(read: (name: string) => string | undefined | null): Appearance {
  return parseAppearance(
    read(appearanceCookieName) ?? read("auth360_platform_appearance") ?? read("customer_ui_theme"),
  );
}

export function favicon(mode?: ThemeMode) {
  return mode === "dark"
    ? "/favicon-dark.svg"
    : mode === "system"
      ? "/favicon-system.svg"
      : "/favicon.svg";
}
