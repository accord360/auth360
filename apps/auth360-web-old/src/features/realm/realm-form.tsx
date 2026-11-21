import { toast } from "sonner";
import { Link } from "@tanstack/react-router";
import { UnsavedChanges } from "@/components/unsaved-changes";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { z } from "zod";
import { Button } from "@auth360/identity-core-ui/components/button";
import { Input } from "@auth360/identity-core-ui/components/input";
import {
  Field,
  FieldLabel,
  FieldError,
  FieldGroup,
} from "@auth360/identity-core-ui/components/field";
import { realmInput } from "@/lib/realm-schema";

export function RealmForm({
  onSubmit,
  onSuccess,
  cancelHref,
}: {
  onSuccess?: () => Promise<void>;
  cancelHref?: string;
  onSubmit: (value: z.infer<typeof realmInput>) => Promise<{ error?: string }>;
}) {
  const [result, setResult] = useState<string | null>(null);
  const form = useForm({
    defaultValues: { name: "", slug: "" },
    validators: { onChange: realmInput },
    onSubmit: async ({ value }) => {
      setResult(null);
      try {
        const response = await onSubmit(realmInput.parse(value));
        setResult(response.error ?? "Realm Created.");
        if (!response.error) {
          toast.success("Realm created.");
          form.reset();
          await onSuccess?.();
        }
      } catch {
        setResult("Unable to create this Realm. Try again.");
      }
    },
  });
  return (
    <>
      {cancelHref && <UnsavedChanges isDirty={() => form.store.state.isDirty} />}
      <form
        className="grid gap-5"
        onSubmit={(event) => {
          event.preventDefault();
          void form.handleSubmit();
        }}
      >
        <FieldGroup>
          <form.Field name="name">
            {(field) => (
              <Field data-invalid={field.state.meta.errors.length > 0}>
                <FieldLabel htmlFor="realm-name">Realm Name</FieldLabel>
                <Input
                  id="realm-name"
                  name={field.name}
                  value={field.state.value}
                  onChange={(e) => field.handleChange(e.target.value)}
                  onBlur={field.handleBlur}
                  aria-invalid={field.state.meta.errors.length > 0}
                  aria-describedby={
                    field.state.meta.errors.length > 0 ? "realm-name-error" : undefined
                  }
                />
                <FieldError id="realm-name-error" errors={field.state.meta.errors} />
              </Field>
            )}
          </form.Field>
          <form.Field name="slug">
            {(field) => (
              <Field data-invalid={field.state.meta.errors.length > 0}>
                <FieldLabel htmlFor="realm-slug">Realm Slug</FieldLabel>
                <Input
                  id="realm-slug"
                  name={field.name}
                  value={field.state.value}
                  onChange={(e) => field.handleChange(e.target.value)}
                  onBlur={field.handleBlur}
                  aria-invalid={field.state.meta.errors.length > 0}
                  aria-describedby={
                    field.state.meta.errors.length > 0 ? "realm-slug-error" : undefined
                  }
                />
                <FieldError id="realm-slug-error" errors={field.state.meta.errors} />
              </Field>
            )}
          </form.Field>
        </FieldGroup>
        {result && <p role="status">{result}</p>}
        <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
          {([canSubmit, submitting]) => (
            <Button type="submit" disabled={!canSubmit || submitting}>
              {submitting ? "Creating…" : "Create Realm"}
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
