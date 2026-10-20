import { useEffect, useState } from "react";
import { Moon, Sun } from "lucide-react";
import { Button } from "./ui/button";
import { palettes, type Palette } from "../lib/theme";

export function ThemeControls() {
  const [dark, setDark] = useState(false);
  const [palette, setPalette] = useState<Palette>("emerald");
  useEffect(() => {
    const root = document.documentElement;
    setDark(
      root.dataset.theme === "dark" ||
        (!root.dataset.theme && matchMedia("(prefers-color-scheme: dark)").matches),
    );
    const stored = root.dataset.palette;
    if (palettes.includes(stored as Palette)) setPalette(stored as Palette);
  }, []);
  return (
    <div className="flex items-center gap-2">
      <Button
        variant="ghost"
        size="icon"
        aria-label={dark ? "Use Light Mode" : "Use Dark Mode"}
        onClick={() => {
          const mode = dark ? "light" : "dark";
          document.documentElement.dataset.theme = mode;
          try {
            localStorage.setItem("auth360-theme", mode);
          } catch {
            /* Device preferences may be unavailable. */
          }
          setDark(!dark);
        }}
      >
        {dark ? <Sun /> : <Moon />}
      </Button>
      <Button
        variant="ghost"
        aria-label={`Palette: ${palette}. Choose Next Palette`}
        onClick={() => {
          const next = palettes[(palettes.indexOf(palette) + 1) % palettes.length];
          document.documentElement.dataset.palette = next;
          try {
            localStorage.setItem("auth360-palette", next);
          } catch {
            /* Preferences are optional. */
          }
          setPalette(next);
        }}
      >
        {palette[0].toUpperCase() + palette.slice(1)}
      </Button>
    </div>
  );
}
