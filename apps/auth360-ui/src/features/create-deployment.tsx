import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useNavigate } from "@tanstack/react-router";
import { z } from "zod";
import {
  Button,
  Field,
  FieldLabel,
  FieldDescription,
  FieldError,
  Input,
} from "@auth360/identity-core-ui";
import { createDeployment } from "../server/platform.functions";
export function CreateDeployment({ workspace }: { workspace: string }) {
  const [key] = useState(() => crypto.randomUUID());
  const [error, setError] = useState("");
  const navigate = useNavigate();
  const form = useForm({
    defaultValues: { name: "", administrator_identifier: "" },
    validators: {
      onSubmit: z.object({
        name: z.string().trim().min(1, "Enter a name").max(120),
        administrator_identifier: z.string().email("Enter an email address").max(320),
      }),
    },
    onSubmit: async ({ value }) => {
      setError("");
      try {
        const result = await createDeployment({
          data: { workspace, ...value, idempotency_key: key },
        });
        if (result.ok)
          await navigate({ to: "/workspaces/$workspaceId", params: { workspaceId: workspace } });
        else setError(result.error);
      } catch {
        setError("The request was interrupted. Try again to resume the same request.");
      }
    },
  });
  return (
    <div className="mx-auto max-w-2xl py-4">
      <a className="text-primary" href={`/workspaces/${workspace}`}>
        ← Back to workspace
      </a>
      <h1 className="mt-8 text-3xl font-semibold">Create a Customer Identity server</h1>
      <p className="mt-3 text-muted-foreground">
        A separate local server with its own database, customers and product administrators.
      </p>
      <form
        className="mt-8 space-y-6"
        onSubmit={(event) => {
          event.preventDefault();
          event.stopPropagation();
          void form.handleSubmit();
        }}
      >
        <form.Field name="name">
          {(field) => (
            <Field>
              <FieldLabel htmlFor="deployment-name">Server name</FieldLabel>
              <Input
                id="deployment-name"
                value={field.state.value}
                onChange={(e) => field.handleChange(e.target.value)}
                onBlur={field.handleBlur}
                aria-describedby="deployment-name-help"
              />
              <FieldDescription id="deployment-name-help">
                A name for your team to recognize. It does not change the server’s identity.
              </FieldDescription>
              <FieldError errors={field.state.meta.errors} />
            </Field>
          )}
        </form.Field>
        <form.Field name="administrator_identifier">
          {(field) => (
            <Field>
              <FieldLabel htmlFor="administrator-email">Product administrator email</FieldLabel>
              <Input
                id="administrator-email"
                type="email"
                autoComplete="email"
                value={field.state.value}
                onChange={(e) => field.handleChange(e.target.value)}
                onBlur={field.handleBlur}
                aria-describedby="administrator-email-help"
              />
              <FieldDescription id="administrator-email-help">
                This is a separate product administrator. Workspace membership does not grant access
                to the product console.
              </FieldDescription>
              <FieldError errors={field.state.meta.errors} />
            </Field>
          )}
        </form.Field>
        <p className="rounded-lg border p-4 text-sm">
          The server runs locally under the root Docker Compose project. Stopping or retiring it
          preserves its data. Running <code>docker compose down -v</code> removes all root-project
          data.
        </p>
        {error && (
          <p role="alert" className="text-destructive">
            {error}
          </p>
        )}
        <form.Subscribe selector={(state) => state.isSubmitting}>
          {(pending) => (
            <Button type="submit" disabled={pending}>
              {pending ? "Creating…" : "Create server"}
            </Button>
          )}
        </form.Subscribe>
      </form>
    </div>
  );
}
