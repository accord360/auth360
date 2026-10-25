import { useEffect } from "react";
import { useConsoleStore } from "@/stores/console-store";
import { ThemeButtons } from "@auth360/identity-core-ui/components/theme-buttons";
import { palettes, type Palette } from "../lib/theme";

export function ThemeControls() {
  const palette = useConsoleStore((state) => state.palette);
  const setAppearance = useConsoleStore((state) => state.setAppearance);
  useEffect(() => {
    const root = document.documentElement;
    setAppearance({
      dark:
        root.dataset.theme === "dark" ||
        (!root.dataset.theme && matchMedia("(prefers-color-scheme: dark)").matches),
    });
    const stored = root.dataset.palette;
    if (palettes.includes(stored as Palette)) setAppearance({ palette: stored as Palette });
  }, [setAppearance]);
  const changeMode = (mode: "light" | "dark") => {
    document.documentElement.dataset.theme = mode;
    try {
      localStorage.setItem("auth360-theme", mode);
    } catch {
      /* Preferences are optional. */
    }
    setAppearance({ dark: mode === "dark" });
  };
  return (
    <ThemeButtons
      onMode={changeMode}
      onNextPalette={() => {
        const stored = document.documentElement.dataset.palette as Palette;
        const current = palettes.includes(stored) ? stored : palette;
        const next = palettes[(palettes.indexOf(current) + 1) % palettes.length];
        document.documentElement.dataset.palette = next;
        try {
          localStorage.setItem("auth360-palette", next);
        } catch {
          /* Optional preference. */
        }
        setAppearance({ palette: next });
      }}
    />
  );
}
