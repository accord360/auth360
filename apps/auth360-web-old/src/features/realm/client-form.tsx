import { toast } from "sonner";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { Link, useRouter } from "@tanstack/react-router";
import { getClient, updateClient, createClient } from "@/server/client.functions";
import {
  applicationTypes,
  updateClientInput,
  createClientInput,
  callbackInput,
  realmHref,
  type ClientScope,
} from "@/lib/client-schema";
import { z } from "zod";
import { FormFailure } from "@auth360/identity-core-ui/components/form-failure";
import { UnsavedChanges } from "@/components/unsaved-changes";
import {
  TextField,
  ChoiceField,
  BooleanField,
} from "@auth360/identity-core-ui/components/form-fields";
import {
  FieldGroup,
  FieldSet,
  FieldLegend,
  FieldError,
} from "@auth360/identity-core-ui/components/field";
import { Button } from "@auth360/identity-core-ui/components/button";

export function ClientForm({
  client,
  scope,
  mode,
}: {
  client?: Awaited<ReturnType<typeof getClient>>["client"];
  scope: ClientScope;
  mode: "create" | "edit";
}) {
  const router = useRouter();
  const [conflict, setConflict] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const defaults: z.infer<typeof updateClientInput> = client
    ? updateClientInput.parse({ ...client, expected_revision: client.config_revision })
    : {
        expected_revision: 0,
        name: "",
        application_type: "single_page_web",
        client_type: "public",
        token_endpoint_auth_method: "none",
        status: "active",
        grant_types: ["authorization_code"],
        require_pkce: true,
        require_dpop: false,
      };
  const initial = { ...defaults, callback_uri: "" };
  const schema = updateClientInput
    .extend({ callback_uri: z.string() })
    .superRefine((value, context) => {
      if (mode === "create" && value.application_type !== "machine_to_machine") {
        const result = callbackInput.safeParse(value.callback_uri);
        if (!result.success)
          for (const issue of result.error.issues)
            context.addIssue({ code: "custom", path: ["callback_uri"], message: issue.message });
      }
    });
  const form = useForm({
    defaultValues: initial,
    validators: { onChange: schema },
    onSubmit: async ({ value }) => {
      setMessage(null);
      setConflict(false);
      try {
        const result =
          mode === "create"
            ? await createClient({ data: { scope, input: createClientInput.parse(value) } })
            : await updateClient({
                data: { scope, clientId: client!.id, input: updateClientInput.parse(value) },
              });
        if (result.error) {
          setMessage(result.error);
          setConflict("conflict" in result && result.conflict === true);
        } else {
          form.reset(value);
          const id = "id" in result && typeof result.id === "string" ? result.id : client!.id;
          await router.invalidate();
          toast.success("Changes saved.");
          await router.navigate({ to: String(`${realmHref(scope)}/clients/${id}`) });
        }
      } catch {
        setMessage("Unable to update this Client. Try again.");
      }
    },
  });
  return (
    <>
      <UnsavedChanges isDirty={() => form.store.state.isDirty} />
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
          <form.Subscribe selector={(state) => state.values.application_type}>
            {(type) =>
              mode === "create" &&
              type !== "machine_to_machine" && (
                <form.Field name="callback_uri">
                  {(field) => (
                    <TextField
                      label="Callback URI"
                      description="Use the exact callback URI registered by your application."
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
          {mode === "edit" && (
            <>
              <form.Field name="status">
                {(field) => (
                  <ChoiceField
                    label="Client Status"
                    value={field.state.value}
                    onChange={(value) =>
                      field.handleChange(updateClientInput.shape.status.parse(value))
                    }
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
                      field.handleChange(
                        updateClientInput.shape.token_endpoint_auth_method.parse(value),
                      )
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
            </>
          )}
          {(mode === "edit"
            ? (["require_pkce", "require_dpop"] as const)
            : (["require_dpop"] as const)
          ).map((name) => (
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
        <FormFailure
          message={message}
          conflict={conflict}
          onReload={() => {
            form.reset();
            window.location.reload();
          }}
        />
        <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
          {([canSubmit, submitting]) => (
            <Button type="submit" disabled={!canSubmit || submitting}>
              {submitting ? "Saving…" : mode === "create" ? "Create Client" : "Save Client"}
            </Button>
          )}
        </form.Subscribe>
        <Button asChild variant="outline">
          <Link
            to={String(
              client ? `${realmHref(scope)}/clients/${client.id}` : `${realmHref(scope)}/clients`,
            )}
          >
            Cancel
          </Link>
        </Button>
      </form>
    </>
  );
}
