import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useNavigate } from "@tanstack/react-router";
import { z } from "zod";
import {
  Button,
  Field,
  FieldLabel,
  FieldError,
  FieldDescription,
  Input,
} from "@auth360/identity-core-ui";
import { createTeam } from "../server/platform.functions";
export function TeamCreate() {
  const navigate = useNavigate();
  const [error, setError] = useState("");
  const form = useForm({
    defaultValues: { name: "" },
    validators: {
      onSubmit: z.object({ name: z.string().trim().min(1, "Enter a workspace name").max(120) }),
    },
    onSubmit: async ({ value }) => {
      setError("");
      try {
        const result = await createTeam({ data: value });
        if (result.ok && result.id)
          await navigate({ to: "/workspaces/$workspaceId", params: { workspaceId: result.id } });
        else setError("Workspace could not be created.");
      } catch {
        setError("Workspace creation is unavailable. Try again.");
      }
    },
  });
  return (
    <section className="rounded-xl border bg-card p-6">
      <h2 className="text-xl font-semibold">Create a team workspace</h2>
      <form
        className="mt-4 space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          void form.handleSubmit();
        }}
      >
        <form.Field name="name">
          {(field) => (
            <Field>
              <FieldLabel htmlFor="team-name">Workspace name</FieldLabel>
              <Input
                id="team-name"
                value={field.state.value}
                onChange={(e) => field.handleChange(e.target.value)}
                onBlur={field.handleBlur}
              />
              <FieldDescription>
                You become its Owner and can invite collaborators.
              </FieldDescription>
              <FieldError errors={field.state.meta.errors} />
            </Field>
          )}
        </form.Field>
        {error && <p role="alert">{error}</p>}
        <form.Subscribe selector={(s) => s.isSubmitting}>
          {(pending) => (
            <Button type="submit" disabled={pending}>
              {pending ? "Creating…" : "Create workspace"}
            </Button>
          )}
        </form.Subscribe>
      </form>
    </section>
  );
}
