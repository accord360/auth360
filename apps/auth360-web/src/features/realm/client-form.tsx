import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { z } from "zod";
import { createClientInput, applicationTypes } from "@/lib/client-schema";
import { TextField, ChoiceField, BooleanField } from "@/components/form-fields";
import { FieldGroup } from "@/components/ui/field";
import { Button } from "@/components/ui/button";

export function ClientForm({
  onSubmit,
}: {
  onSubmit: (value: z.infer<typeof createClientInput>) => Promise<{ error: string | null }>;
}) {
  const [error, setError] = useState<string | null>(null);
  const form = useForm({
    defaultValues: {
      name: "",
      application_type: "single_page_web",
      callback_uri: "",
      require_dpop: false,
    } as z.infer<typeof createClientInput>,
    validators: { onChange: createClientInput },
    onSubmit: async ({ value }) => {
      setError(null);
      try {
        const result = await onSubmit(createClientInput.parse(value));
        setError(result.error);
        if (!result.error) form.reset();
      } catch {
        setError("Unable to create this Client. Try again.");
      }
    },
  });
  return (
    <form
      className="space-y-5"
      onSubmit={(event) => {
        event.preventDefault();
        void form.handleSubmit();
      }}
    >
      <FieldGroup>
        <form.Field name="name">
          {(field) => (
            <TextField
              label="Client Name"
              name={field.name}
              value={field.state.value}
              onChange={(event) => field.handleChange(event.target.value)}
              onBlur={field.handleBlur}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
        <form.Field name="application_type">
          {(field) => (
            <ChoiceField
              label="Application Type"
              value={field.state.value}
              onChange={(value) =>
                field.handleChange(createClientInput.shape.application_type.parse(value))
              }
              options={Object.entries(applicationTypes)}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
        <form.Subscribe selector={(state) => state.values.application_type}>
          {(type) =>
            type !== "machine_to_machine" && (
              <form.Field name="callback_uri">
                {(field) => (
                  <TextField
                    label="Callback URI"
                    description="Use the exact callback URI registered by your application."
                    name={field.name}
                    value={field.state.value}
                    onChange={(event) => field.handleChange(event.target.value)}
                    onBlur={field.handleBlur}
                    errors={field.state.meta.errors}
                  />
                )}
              </form.Field>
            )
          }
        </form.Subscribe>
        <form.Field name="require_dpop">
          {(field) => (
            <BooleanField
              label="Require DPoP"
              value={field.state.value}
              onChange={field.handleChange}
            />
          )}
        </form.Field>
      </FieldGroup>
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, submitting]) => (
          <Button type="submit" disabled={!canSubmit || submitting}>
            {submitting ? "Creating…" : "Create Client"}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
