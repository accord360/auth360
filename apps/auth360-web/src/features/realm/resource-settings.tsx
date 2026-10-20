import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { TextField, ChoiceField, BooleanField } from "@/components/form-fields";
import { FieldGroup } from "@/components/ui/field";
import { Button } from "@/components/ui/button";
import { resourceSettings } from "@/lib/resource-schema";
import type { ClientScope } from "@/lib/client-schema";
import { updateResource, getResource } from "@/server/resource.functions";
export function ResourceSettings({
  scope,
  resource,
}: {
  scope: ClientScope;
  resource: Awaited<ReturnType<typeof getResource>>["resource"];
}) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: {
      name: resource.name,
      audience: resource.audience,
      status: resource.status as "active" | "disabled",
      require_dpop: resource.require_dpop,
    },
    validators: { onChange: resourceSettings },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await updateResource({
          data: {
            scope,
            resourceId: resource.id,
            input: { ...value, expected_revision: resource.config_revision },
          },
        });
        setMessage(result.error ?? "Saved.");
        if (!result.error) await router.invalidate();
      } catch {
        setMessage("Unable to save. Try again.");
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
        {(["name", "audience"] as const).map((name) => (
          <form.Field key={name} name={name}>
            {(field) => (
              <TextField
                label={name === "name" ? "Resource Name" : "Audience"}
                value={field.state.value}
                onChange={(event) => field.handleChange(event.target.value)}
                onBlur={field.handleBlur}
                errors={field.state.meta.errors}
              />
            )}
          </form.Field>
        ))}
        <form.Field name="status">
          {(field) => (
            <ChoiceField
              label="Resource Status"
              value={field.state.value}
              onChange={(value) => field.handleChange(value as "active" | "disabled")}
              options={[
                ["active", "Active"],
                ["disabled", "Disabled"],
              ]}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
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
      {message && <p role="status">{message}</p>}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, pending]) => (
          <Button disabled={!canSubmit || pending} type="submit">
            {pending ? "Saving…" : "Save Resource Server"}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
