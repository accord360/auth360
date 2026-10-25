/** Supported palettes shared by all identity UI hosts. */
export const palettes = ["emerald", "indigo", "amber", "slate"] as const;
/** Supported explicit color schemes. */
export const modes = ["light", "dark"] as const;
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
    : { mode: "light", palette: "emerald" };
}
