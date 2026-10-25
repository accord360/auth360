import { toast } from "sonner";
import { UnsavedChanges } from "./unsaved-changes";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { z } from "zod";
import { TextField } from "@auth360/identity-core-ui/components/form-fields";
import { FieldGroup } from "@auth360/identity-core-ui/components/field";
import { Button } from "@auth360/identity-core-ui/components/button";

export function PairForm({
  nameLabel,
  nameReadOnly = false,
  valueLabel,
  nameSchema,
  valueSchema,
  submitLabel,
  onSubmit,
  initialValues,
  onSuccess,
  cancelHref,
}: {
  nameLabel: string;
  nameReadOnly?: boolean;
  valueLabel: string;
  nameSchema: z.ZodType<string, string>;
  valueSchema: z.ZodType<string, string>;
  submitLabel: string;
  onSubmit: (value: { name: string; value: string }) => Promise<{ error: string | null }>;
  initialValues?: { name: string; value: string };
  onSuccess?: () => Promise<void>;
  cancelHref?: string;
}) {
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: initialValues ?? { name: "", value: "" },
    validators: { onChange: z.object({ name: nameSchema, value: valueSchema }) },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await onSubmit(value);
        setMessage(result.error ?? "Saved.");
        if (!result.error) {
          toast.success("Changes saved.");
          if (onSuccess) {
            form.reset(value);
            await onSuccess();
          } else if (!initialValues) form.reset();
        }
      } catch {
        setMessage("Unable to save. Try again.");
      }
    },
  });
  return (
    <>
      {cancelHref && <UnsavedChanges isDirty={() => form.store.state.isDirty} />}
      <form
        className="space-y-5"
        onSubmit={(event) => {
          event.preventDefault();
          void form.handleSubmit();
        }}
      >
        <FieldGroup>
          {(["name", "value"] as const).map((name) => (
            <form.Field key={name} name={name}>
              {(field) => (
                <TextField
                  label={name === "name" ? nameLabel : valueLabel}
                  readOnly={name === "name" && nameReadOnly}
                  value={field.state.value}
                  onChange={(event) => field.handleChange(event.target.value)}
                  onBlur={field.handleBlur}
                  errors={field.state.meta.errors}
                />
              )}
            </form.Field>
          ))}
        </FieldGroup>
        {message && <p role="status">{message}</p>}
        <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
          {([canSubmit, submitting]) => (
            <Button type="submit" disabled={!canSubmit || submitting}>
              {submitting ? "Saving…" : submitLabel}
            </Button>
          )}
        </form.Subscribe>
        {cancelHref && (
          <Button asChild variant="outline">
            <Link to={cancelHref}>Cancel</Link>
          </Button>
        )}
      </form>
    </>
  );
}
