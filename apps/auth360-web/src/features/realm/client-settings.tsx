import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { getClient, updateClient } from "@/server/client.functions";
import { applicationTypes, updateClientInput, type ClientScope } from "@/lib/client-schema";
import { TextField, ChoiceField, BooleanField } from "@/components/form-fields";
import { FieldGroup, FieldSet, FieldLegend, FieldError } from "@/components/ui/field";
import { Button } from "@/components/ui/button";

export function ClientSettings({
  client,
  scope,
  onSaved,
}: {
  client: Awaited<ReturnType<typeof getClient>>["client"];
  scope: ClientScope;
  onSaved: () => void;
}) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const initial = updateClientInput.parse({ ...client, expected_revision: client.config_revision });
  const form = useForm({
    defaultValues: initial,
    validators: { onChange: updateClientInput },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await updateClient({ data: { scope, clientId: client.id, input: value } });
        if (result.error) setMessage(result.error);
        else {
          onSaved();
          await router.invalidate();
        }
      } catch {
        setMessage("Unable to update this Client. Try again.");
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
                field.handleChange(updateClientInput.shape.application_type.parse(value))
              }
              options={Object.entries(applicationTypes)}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
        <form.Field name="status">
          {(field) => (
            <ChoiceField
              label="Client Status"
              value={field.state.value}
              onChange={(value) => field.handleChange(updateClientInput.shape.status.parse(value))}
              options={[
                ["active", "Active"],
                ["disabled", "Disabled"],
              ]}
            />
          )}
        </form.Field>
        <form.Field name="client_type">
          {(field) => (
            <ChoiceField
              label="Client Type"
              value={field.state.value}
              onChange={(value) =>
                field.handleChange(updateClientInput.shape.client_type.parse(value))
              }
              options={[
                ["public", "Public"],
                ["confidential", "Confidential"],
              ]}
            />
          )}
        </form.Field>
        <form.Field name="token_endpoint_auth_method">
          {(field) => (
            <ChoiceField
              label="Token Endpoint Authentication"
              value={field.state.value}
              onChange={(value) =>
                field.handleChange(updateClientInput.shape.token_endpoint_auth_method.parse(value))
              }
              options={[
                ["none", "None"],
                ["client_secret_basic", "Client Secret Basic"],
                ["private_key_jwt", "Private Key JWT"],
              ]}
            />
          )}
        </form.Field>
        <form.Field name="grant_types">
          {(field) => (
            <FieldSet>
              <FieldLegend>Grant Types</FieldLegend>
              {(["authorization_code", "refresh_token", "client_credentials"] as const).map(
                (grant) => (
                  <BooleanField
                    key={grant}
                    label={grant.replaceAll("_", " ")}
                    value={field.state.value.includes(grant)}
                    onChange={(checked) =>
                      field.handleChange(
                        checked
                          ? [...field.state.value, grant]
                          : field.state.value.filter((item) => item !== grant),
                      )
                    }
                  />
                ),
              )}
              <FieldError errors={field.state.meta.errors} />
            </FieldSet>
          )}
        </form.Field>
        {(["require_pkce", "require_dpop"] as const).map((name) => (
          <form.Field key={name} name={name}>
            {(field) => (
              <BooleanField
                label={name === "require_pkce" ? "Require PKCE" : "Require DPoP"}
                value={field.state.value}
                onChange={field.handleChange}
              />
            )}
          </form.Field>
        ))}
      </FieldGroup>
      {message && <p role="status">{message}</p>}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, submitting]) => (
          <Button type="submit" disabled={!canSubmit || submitting}>
            {submitting ? "Saving…" : "Save Client"}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
