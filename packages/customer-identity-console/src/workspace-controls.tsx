import { useId } from "react";
import { Palette, ChevronDown, Boxes } from "lucide-react";
import { Field, FieldLabel, Button } from "@auth360/identity-console-ui";
import type { Page } from "./models";
const label = (value: string) => value.charAt(0).toUpperCase() + value.slice(1);

export function AppearanceControls({ page }: { page: Page }) {
  const id = useId();
  const { mode, palette } = page.appearance ?? { mode: "light", palette: "emerald" };
  const returnTo =
    page.path + (page.query.action ? `?action=${encodeURIComponent(page.query.action)}` : "");
  const hidden = (
    <>
      <input type="hidden" name="_csrf" value={page.csrf} />
      <input type="hidden" name="context" value={page.admin ? "admin" : page.directory} />
      <input type="hidden" name="return_to" value={returnTo} />
    </>
  );
  return (
    <details className="appearance-menu">
      <summary>
        <Palette size={15} />
        Appearance
        <ChevronDown size={13} />
      </summary>
      <form action="/theme" method="post" className="appearance-toggle">
        {hidden}
        <input type="hidden" name="palette" value={palette} />
        <span id={id + "-mode"}>Dark mode</span>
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
      <form action="/theme" method="post">
        {hidden}
        <input type="hidden" name="mode" value={mode} />
        <Field>
          <FieldLabel htmlFor={id + "-palette"}>Accent</FieldLabel>
          <select
            id={id + "-palette"}
            name="palette"
            defaultValue={palette}
            onChange={(event) => event.currentTarget.form?.requestSubmit()}
          >
            {["emerald", "indigo", "amber", "slate"].map((value) => (
              <option key={value} value={value}>
                {label(value)}
              </option>
            ))}
          </select>
        </Field>
        <noscript>
          <Button variant="outline">Apply accent</Button>
        </noscript>
      </form>
    </details>
  );
}

export function DirectorySwitcher({ page, adminBase }: { page: Page; adminBase: string }) {
  const id = useId();
  return (
    <Field>
      <FieldLabel className="sr-only" htmlFor={id}>
        Switch directory
      </FieldLabel>
      <div className="directory-select">
        <Boxes size={16} aria-hidden="true" />
        <select
          id={id}
          title={page.directoryName ?? "Switch directory"}
          value={page.directory}
          onChange={(e) => {
            window.location.href = `${adminBase}/identity-directories/${e.target.value}`;
          }}
        >
          {!page.directories.some((d) => d.id === page.directory) && (
            <option value={page.directory}>{page.directoryName ?? "Current directory"}</option>
          )}
          {page.directories.map((d) => (
            <option key={d.id} value={d.id}>
              {d.name}
            </option>
          ))}
        </select>
        <ChevronDown size={14} aria-hidden="true" />
      </div>
    </Field>
  );
}
