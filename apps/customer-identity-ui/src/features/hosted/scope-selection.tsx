import { Field, FieldLabel, FieldDescription, Textarea } from "@auth360/identity-core-ui";
import type { ScopeCatalog } from "../../server/scope-catalog.server";
import { permissionLabel } from "./consent";

/** Native controls: no password, token or credential hydration is introduced. */
export function ScopeSelection({ catalog, value = "" }: { catalog: ScopeCatalog; value?: string }) {
  const selected = new Set(
    value
      .split(/\r?\n/)
      .map((value) => value.trim())
      .filter(Boolean),
  );
  const known = new Set(catalog.options.map((option) => option.value));
  const manual = [...selected].filter((value) => !known.has(value)).join("\n");
  return (
    <fieldset className="grid min-w-0 gap-4 rounded-xl border p-4">
      <legend className="px-1 font-semibold">Provider scopes</legend>
      <p className="text-sm text-muted-foreground">
        Choose the permissions this OAuth configuration may request. Suggestions describe provider
        support, not permissions already granted to your client or customers. Select at most 20
        scopes.
      </p>
      <input type="hidden" name="_scope_picker" value="1" />
      <p className="text-xs text-muted-foreground" role="status">
        {catalog.state === "published"
          ? "Loaded from the provider’s published catalog."
          : catalog.state === "fallback"
            ? "The published catalog is unavailable. Showing bundled suggestions; manual entry remains available."
            : "This service uses manual scope entry."}
      </p>
      {!!catalog.options.length && (
        <div
          className="grid max-h-72 gap-3 overflow-y-auto rounded-lg border bg-background p-3"
          aria-label="Available provider scopes"
        >
          {catalog.options.map((option, index) => {
            const knownLabel = permissionLabel(option.value);
            const label =
              knownLabel !== option.value ? knownLabel : option.description || option.value;
            return (
              <Field key={option.value}>
                <FieldLabel htmlFor={`scope-choice-${index}`} className="items-start">
                  <input
                    className="mt-1 shrink-0 accent-primary"
                    type="checkbox"
                    id={`scope-choice-${index}`}
                    name="scope_choice"
                    value={option.value}
                    defaultChecked={selected.has(option.value)}
                  />
                  <span className="min-w-0 break-words">{label}</span>
                </FieldLabel>
                <FieldDescription className="break-all pl-5 font-mono text-xs">
                  {option.value}
                </FieldDescription>
              </Field>
            );
          })}
        </div>
      )}
      <Field>
        <FieldLabel htmlFor="scopes">Additional scopes (manual)</FieldLabel>
        <Textarea
          id="scopes"
          name="scopes"
          rows={3}
          maxLength={8192}
          defaultValue={manual}
          aria-describedby="manual-scopes-help"
        />
        <FieldDescription id="manual-scopes-help">
          Enter exact scope tokens, one per line. Custom scopes are kept when editing. Checked and
          manually entered scopes are combined without duplicates; saving does not expand existing
          customer approvals.
        </FieldDescription>
      </Field>
      {catalog.source && (
        <a
          className="text-xs text-primary underline"
          href={catalog.source}
          target="_blank"
          rel="noreferrer noopener"
        >
          View published scope catalog
        </a>
      )}
    </fieldset>
  );
}
