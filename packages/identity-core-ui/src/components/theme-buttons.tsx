import { Moon, Sun, Palette as PaletteIcon } from "lucide-react";
import { Button } from "./button";
import { palettes, type ThemeMode } from "../lib/theme";
/** Hydrated appearance actions with host-supplied preference persistence. */
export function ThemeButtons({
  onMode,
  onNextPalette,
}: {
  onMode: (mode: ThemeMode) => void;
  onNextPalette: () => void;
}) {
  return (
    <div className="flex items-center gap-2">
      <Button
        variant="ghost"
        size="icon"
        className="hidden dark:inline-flex"
        aria-label="Use Light Mode"
        onClick={() => onMode("light")}
      >
        <Sun />
      </Button>
      <Button
        variant="ghost"
        size="icon"
        className="dark:hidden"
        aria-label="Use Dark Mode"
        onClick={() => onMode("dark")}
      >
        <Moon />
      </Button>
      <Button variant="ghost" onClick={onNextPalette}>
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
