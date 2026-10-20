import { useEffect } from "react";
import { Moon, Sun, Palette as PaletteIcon } from "lucide-react";
import { useConsoleStore } from "@/stores/console-store";
import { Button } from "./ui/button";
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
    <div className="flex items-center gap-2">
      <Button
        variant="ghost"
        size="icon"
        className="hidden dark:inline-flex"
        aria-label="Use Light Mode"
        onClick={() => changeMode("light")}
      >
        <Sun />
      </Button>
      <Button
        variant="ghost"
        size="icon"
        className="dark:hidden"
        aria-label="Use Dark Mode"
        onClick={() => changeMode("dark")}
      >
        <Moon />
      </Button>
      <Button
        variant="ghost"
        onClick={() => {
          const stored = document.documentElement.dataset.palette as Palette;
          const current = palettes.includes(stored) ? stored : palette;
          const next = palettes[(palettes.indexOf(current) + 1) % palettes.length];
          document.documentElement.dataset.palette = next;
          try {
            localStorage.setItem("auth360-palette", next);
          } catch {
            /* Preferences are optional. */
          }
          setAppearance({ palette: next });
        }}
      >
        <PaletteIcon aria-hidden="true" />
        <span className="sr-only">Palette: </span>
        {palettes.map((value) => (
          <span key={value} className="theme-palette-name" data-palette-name={value}>
            {value[0].toUpperCase() + value.slice(1)}
          </span>
        ))}
        <span className="sr-only">. Choose Next Palette</span>
      </Button>
    </div>
  );
}
