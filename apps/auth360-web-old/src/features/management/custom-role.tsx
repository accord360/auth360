import { toast } from "sonner";
import { UnsavedChanges } from "@/components/unsaved-changes";
import { FormFailure } from "@auth360/identity-core-ui/components/form-failure";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { z } from "zod";
import { Link, useRouter } from "@tanstack/react-router";
import { TextField, BooleanField } from "@auth360/identity-core-ui/components/form-fields";
import { FieldGroup, FieldError } from "@auth360/identity-core-ui/components/field";
import { Button } from "@auth360/identity-core-ui/components/button";
import { managementRoleInput } from "@/lib/management-schema";
import {
  getManagementRoles,
  createManagementRole,
  updateManagementRole,
} from "@/server/management.functions";
type Data = Awaited<ReturnType<typeof getManagementRoles>>;
export function CustomRoleForm({
  tenantId,
  catalog,
  role,
}: {
  tenantId: string;
  catalog: Data["catalog"];
  role?: Data["roles"][number];
}) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const [expectedVersion] = useState(role?.version);
  const [conflict, setConflict] = useState(false);
  const form = useForm({
    defaultValues: {
      code: role?.code ?? "",
      name: role?.name ?? "",
      permissions: role?.permissions ?? ([] as string[]),
      search: "",
    },
    validators: { onChange: managementRoleInput.extend({ search: z.string() }) },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = role
          ? await updateManagementRole({
              data: {
                tenantId,
                roleId: role.id,
                input: {
                  name: value.name,
                  permissions: value.permissions,
                  expected_version: expectedVersion!,
                },
              },
            })
          : await createManagementRole({ data: { tenantId, input: value } });
        setMessage(result.error);
        setConflict("conflict" in result && result.conflict === true);
        if (!result.error) {
          toast.success("Changes saved.");
          form.reset(value);
          await router.invalidate();
          await router.navigate({
            to: String(`/tenants/${tenantId}/roles/${role?.id ?? result.result!.id}`),
          });
        }
      } catch {
        setMessage("Unable to save this management role. Try again.");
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
          {(["code", "name"] as const).map((name) => (
            <form.Field key={name} name={name}>
              {(field) => (
                <TextField
                  label={name === "code" ? "Management Role Code" : "Management Role Name"}
                  disabled={name === "code" && Boolean(role)}
                  value={field.state.value}
                  onChange={(event) => field.handleChange(event.target.value)}
                  onBlur={field.handleBlur}
                  errors={field.state.meta.errors}
                />
              )}
            </form.Field>
          ))}
          <form.Field name="search">
            {(field) => (
              <TextField
                label="Search Management Permissions"
                value={field.state.value}
                onChange={(event) => field.handleChange(event.target.value)}
              />
            )}
          </form.Field>
          <form.Subscribe selector={(state) => state.values.search}>
            {(search) => (
              <form.Field name="permissions">
                {(field) => (
                  <fieldset className="space-y-4">
                    <legend className="mb-3 font-medium">Management Permissions</legend>
                    <div aria-label="Selected management permissions" className="space-y-2">
                      {field.state.value.length === 0 ? (
                        <p>No management permissions selected.</p>
                      ) : (
                        field.state.value.map((code) => (
                          <div
                            className="flex flex-wrap items-center justify-between gap-3"
                            key={code}
                          >
                            <p>
                              {catalog.find((permission) => permission.code === code)?.title ??
                                code}{" "}
                              · {code}
                            </p>
                            <Button
                              type="button"
                              variant="outline"
                              onClick={() =>
                                field.handleChange(
                                  field.state.value.filter((selected) => selected !== code),
                                )
                              }
                            >
                              Remove {code}
                            </Button>
                          </div>
                        ))
                      )}
                    </div>
                    {catalog
                      .filter((permission) =>
                        `${permission.code} ${permission.title} ${permission.description}`
                          .toLowerCase()
                          .includes(search.trim().toLowerCase()),
                      )
                      .map((permission) => (
                        <div key={permission.code} className="space-y-1">
                          <BooleanField
                            label={`${permission.title} · ${permission.code}`}
                            disabled={
                              !permission.composable && !field.state.value.includes(permission.code)
                            }
                            value={field.state.value.includes(permission.code)}
                            onChange={(checked) => {
                              field.handleChange(
                                checked
                                  ? [...field.state.value, permission.code]
                                  : field.state.value.filter((code) => code !== permission.code),
                              );
                            }}
                          />
                          <p className="text-sm text-muted-foreground">
                            {permission.description}
                            {!permission.composable
                              ? " Outside your current authority; cannot be added."
                              : ""}
                          </p>
                        </div>
                      ))}
                    <FieldError errors={field.state.meta.errors} />
                  </fieldset>
                )}
              </form.Field>
            )}
          </form.Subscribe>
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
              {pending ? "Saving…" : role ? "Save Management Role" : "Create Management Role"}
            </Button>
          )}
        </form.Subscribe>
        <Button asChild variant="outline">
          <Link to={String(`/tenants/${tenantId}/roles${role ? `/${role.id}` : ""}`)}>Cancel</Link>
        </Button>
      </form>
    </>
  );
}
