import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { z } from "zod";
import { callbackInput } from "@/lib/client-schema";
import { TextField } from "@auth360/identity-core-ui/components/form-fields";
import { Button } from "@auth360/identity-core-ui/components/button";

export function CallbackForm({
  onSubmit,
}: {
  onSubmit: (uri: string) => Promise<{ error: string | null }>;
}) {
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: { uri: "" },
    validators: { onChange: z.object({ uri: callbackInput }) },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await onSubmit(value.uri);
        setMessage(result.error ?? "Callback URI added.");
        if (!result.error) form.reset();
      } catch {
        setMessage("Unable to add this callback URI. Try again.");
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
      <form.Field name="uri">
        {(field) => (
          <TextField
            label="New Callback URI"
            value={field.state.value}
            onChange={(event) => field.handleChange(event.target.value)}
            onBlur={field.handleBlur}
            errors={field.state.meta.errors}
          />
        )}
      </form.Field>
      {message && <p role="status">{message}</p>}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, submitting]) => (
          <Button type="submit" variant="outline" disabled={!canSubmit || submitting}>
            {submitting ? "Adding…" : "Add Callback URI"}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
