import { z } from "zod";
import { toast } from "sonner";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { Link, useRouter } from "@tanstack/react-router";
import {
  TextField,
  ChoiceField,
  BooleanField,
} from "@auth360/identity-core-ui/components/form-fields";
import { FieldGroup } from "@auth360/identity-core-ui/components/field";
import { Button } from "@auth360/identity-core-ui/components/button";
import { FormFailure } from "@auth360/identity-core-ui/components/form-failure";
import { UnsavedChanges } from "@/components/unsaved-changes";
import { resourceSettings, resourceSlug } from "@/lib/resource-schema";
import { realmHref, type ClientScope } from "@/lib/client-schema";
import { createResource, updateResource, getResource } from "@/server/resource.functions";
export function ResourceSettings({
  scope,
  resource,
  mode = "edit",
}: {
  scope: ClientScope;
  resource?: Awaited<ReturnType<typeof getResource>>["resource"];
  mode?: "create" | "edit";
}) {
  const router = useRouter();
  const [expectedRevision] = useState(resource?.config_revision);
  const [conflict, setConflict] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: {
      slug: resource?.slug ?? "",
      name: resource?.name ?? "",
      audience: resource?.audience ?? "",
      status: (resource?.status ?? "active") as "active" | "disabled",
      require_dpop: resource?.require_dpop ?? false,
    },
    validators: {
      onChange: resourceSettings.extend({
        slug: mode === "create" ? resourceSlug : resourceSlug.or(z.literal("")),
      }),
    },
    onSubmit: async ({ value }) => {
      setMessage(null);
      setConflict(false);
      try {
        const result =
          mode === "create"
            ? await createResource({
                data: {
                  scope,
                  input: { slug: value.slug, name: value.name, audience: value.audience },
                },
              })
            : await updateResource({
                data: {
                  scope,
                  resourceId: resource!.id,
                  input: {
                    name: value.name,
                    audience: value.audience,
                    status: value.status,
                    require_dpop: value.require_dpop,
                    expected_revision: expectedRevision!,
                  },
                },
              });
        setMessage(result.error);
        setConflict("conflict" in result && result.conflict === true);
        if (!result.error) {
          toast.success("Changes saved.");
          form.reset(value);
          const id = "id" in result && typeof result.id === "string" ? result.id : resource!.id;
          await router.invalidate();
          await router.navigate({ to: String(`${realmHref(scope)}/resources/${id}`) });
        }
      } catch {
        setMessage("Unable to save. Try again.");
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
          {(["slug", "name", "audience"] as const).map((name) => (
            <form.Field key={name} name={name}>
              {(field) => (
                <TextField
                  label={
                    name === "slug"
                      ? "Resource Slug"
                      : name === "name"
                        ? "Resource Name"
                        : "Audience"
                  }
                  readOnly={name === "slug" && mode === "edit"}
                  value={field.state.value}
                  onChange={(event) => field.handleChange(event.target.value)}
                  onBlur={field.handleBlur}
                  errors={field.state.meta.errors}
                />
              )}
            </form.Field>
          ))}
          {mode === "edit" && (
            <>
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
            </>
          )}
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
          {([canSubmit, pending]) => (
            <Button disabled={!canSubmit || pending} type="submit">
              {pending
                ? "Saving…"
                : mode === "create"
                  ? "Create Resource Server"
                  : "Save Resource Server"}
            </Button>
          )}
        </form.Subscribe>
        <Button asChild variant="outline">
          <Link
            to={String(
              resource
                ? `${realmHref(scope)}/resources/${resource.id}`
                : `${realmHref(scope)}/resources`,
            )}
          >
            Cancel
          </Link>
        </Button>
      </form>
    </>
  );
}
