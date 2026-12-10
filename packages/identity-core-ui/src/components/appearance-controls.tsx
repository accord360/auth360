import { useUIStrings } from "../lib/ui-text";
import { useId, type ReactNode } from "react";
import { Palette, ChevronDown } from "lucide-react";
import { Field, FieldLabel } from "./field";
import { Button } from "./button";
import { Popover, PopoverTrigger, PopoverContent } from "./popover";
import { palettes, type Appearance } from "../lib/theme";
const label = (value: string) => value.charAt(0).toUpperCase() + value.slice(1);
/** Native preference forms; hosts supply endpoint and CSRF/context fields. */
export function AppearanceControls({
  appearance,
  action,
  hidden,
}: {
  appearance: Appearance;
  action: string;
  hidden?: ReactNode;
}) {
  const ui = useUIStrings();
  const id = useId();
  const { mode, palette } = appearance;
  const forms = (nativeFallback = false) => (
    <>
      <form action={action} method="post" className="appearance-toggle">
        {hidden}
        <input type="hidden" name="palette" value={palette} />
        <span id={id + "-mode"}>{ui("Dark mode")}</span>
        <button
          className="theme-switch"
          type="submit"
          role="switch"
          aria-labelledby={id + "-mode"}
          aria-checked={mode === "dark"}
          name="mode"
          value={mode === "dark" ? "light" : "dark"}
        >
          <span />
        </button>
      </form>
      <form action={action} method="post" className="appearance-accent">
        {hidden}
        <input type="hidden" name="mode" value={mode} />
        <Field>
          <FieldLabel htmlFor={id + "-palette"}>{ui("Accent")}</FieldLabel>
          <div className="appearance-select">
            <select
              id={id + "-palette"}
              name="palette"
              defaultValue={palette}
              onChange={(event) => event.currentTarget.form?.requestSubmit()}
            >
              {palettes.map((value) => (
                <option key={value} value={value}>
                  {ui(label(value))}
                </option>
              ))}
            </select>
            <ChevronDown aria-hidden="true" size={16} />
          </div>
        </Field>
        {nativeFallback && <Button variant="outline">{ui("Apply accent")}</Button>}
      </form>
    </>
  );
  return (
    <>
      <Popover>
        <PopoverTrigger asChild>
          <Button
            variant="ghost"
            className="appearance-trigger group"
            aria-label={ui("Appearance and theme")}
          >
            <Palette size={15} />
            {ui("Appearance")}
            <ChevronDown
              size={13}
              className="group-data-[state=open]:rotate-180 motion-safe:transition-transform"
            />
          </Button>
        </PopoverTrigger>
        <PopoverContent className="appearance-popover" aria-label={ui("Appearance and theme")}>
          {forms()}
        </PopoverContent>
      </Popover>
      <noscript>
        <details>
          <summary>{ui("Appearance and theme")}</summary>
          {forms(true)}
        </details>
      </noscript>
    </>
  );
}
