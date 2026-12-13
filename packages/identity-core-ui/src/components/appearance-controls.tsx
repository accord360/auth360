import { useUIStrings } from "../lib/ui-text";
import { useEffect, useId, useState, type FormEvent, type ReactNode } from "react";
import { Palette, ChevronDown } from "lucide-react";
import { Field, FieldLabel } from "./field";
import { Button } from "./button";
import { Popover, PopoverTrigger, PopoverContent } from "./popover";
import { favicon, modes, parseAppearance, palettes, type Appearance } from "../lib/theme";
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
  const [selection, setSelection] = useState(appearance);
  const [saving, setSaving] = useState(false);
  const { mode, palette } = selection;
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving) return;
    const form = event.currentTarget;
    const data = new FormData(form, (event.nativeEvent as SubmitEvent).submitter);
    const body = new URLSearchParams();
    data.forEach((value, key) => body.append(key, String(value)));
    setSaving(true);
    try {
      const result = await fetch(form.action, {
        method: "POST",
        body,
        headers: { "X-Appearance": "inline" },
        mode: "same-origin",
        redirect: "error",
      });
      if (result.status !== 204) return;
      const next = { mode: body.get("mode"), palette: body.get("palette") } as Appearance;
      Object.assign(document.documentElement.dataset, { theme: next.mode, palette: next.palette });
      const icon = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
      if (icon)
        icon.href = icon.href.replace(/\/favicon(?:-dark|-system)?\.svg$/, favicon(next.mode));
      setSelection(next);
    } catch {
      // Retain the current preference if the request cannot be saved.
    } finally {
      setSaving(false);
    }
  }
  const forms = (nativeFallback = false) => (
    <>
      <form onSubmit={save} action={action} method="post" className="appearance-toggle">
        {hidden}
        <input type="hidden" name="palette" value={palette} />
        <div className="flex flex-wrap gap-1">
          {modes.map((value) => (
            <Button
              key={value}
              type="submit"
              variant={mode === value ? "default" : "outline"}
              size="sm"
              name="mode"
              value={value}
              aria-pressed={mode === value}
              disabled={saving}
            >
              {ui(value === "system" ? "System" : value === "light" ? "Light mode" : "Dark mode")}
            </Button>
          ))}
        </div>
      </form>
      <form onSubmit={save} action={action} method="post" className="appearance-accent">
        {hidden}
        <input type="hidden" name="mode" value={mode} />
        <Field>
          <FieldLabel htmlFor={id + "-palette"}>{ui("Accent")}</FieldLabel>
          <div className="appearance-select">
            <select
              id={id + "-palette"}
              name="palette"
              disabled={saving}
              value={palette}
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

// The public shell receives its validated preference on the server-rendered html element.
export function PublicAppearance({ action }: { action: string }) {
  const [appearance, setAppearance] = useState<Appearance>();
  useEffect(() => {
    const { theme, palette } = document.documentElement.dataset;
    setAppearance(parseAppearance(`${theme}.${palette}`));
  }, []);
  return (
    <AppearanceControls
      key={appearance?.mode ?? "initial"}
      appearance={appearance ?? parseAppearance(null)}
      action={action}
    />
  );
}
