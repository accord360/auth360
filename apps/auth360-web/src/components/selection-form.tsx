import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { z } from "zod";
import { ChoiceField } from "./form-fields";
import { Button } from "./ui/button";

export function SelectionForm({
  label,
  options,
  submitLabel,
  onSubmit,
}: {
  label: string;
  options: Array<readonly [string, string]>;
  submitLabel: string;
  onSubmit: (value: string) => Promise<{ error: string | null }>;
}) {
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: { selected: "" },
    validators: { onChange: z.object({ selected: z.string().min(1, "Select an option.") }) },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await onSubmit(value.selected);
        setMessage(result.error ?? "Saved.");
        if (!result.error) form.reset();
      } catch {
        setMessage("Unable to save. Try again.");
      }
    },
  });
  return (
    <form
      className="space-y-4"
      onSubmit={(event) => {
        event.preventDefault();
        void form.handleSubmit();
      }}
    >
      <form.Field name="selected">
        {(field) => (
          <ChoiceField
            label={label}
            value={field.state.value}
            onChange={field.handleChange}
            options={options}
            errors={field.state.meta.errors}
          />
        )}
      </form.Field>
      {message && <p role="status">{message}</p>}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, submitting]) => (
          <Button
            variant="outline"
            disabled={!canSubmit || submitting || options.length === 0}
            type="submit"
          >
            {submitting ? "Saving…" : submitLabel}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
