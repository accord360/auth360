import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { z } from "zod";
import { ChoiceField } from "@auth360/identity-core-ui/components/form-fields";
import { FieldGroup } from "@auth360/identity-core-ui/components/field";
import { Button } from "@auth360/identity-core-ui/components/button";
import {
  getManagementRoles,
  resolveResourceSet,
  grantManagementUserRole,
  grantManagementGroupRole,
} from "@/server/management.functions";
import { managementRoleId, resourceSetId } from "@/lib/management-schema";

export function ManagementRoleGrant({
  tenantId,
  subjectId,
  group = false,
  onGranted,
}: {
  tenantId: string;
  subjectId: string;
  group?: boolean;
  onGranted: () => Promise<void>;
}) {
  const [choices, setChoices] = useState<Awaited<ReturnType<typeof getManagementRoles>> | null>(
    null,
  );
  const [resolution, setResolution] = useState<Awaited<
    ReturnType<typeof resolveResourceSet>
  > | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [generation, setGeneration] = useState(0);
  const form = useForm({
    defaultValues: { setId: "", roleId: "" },
    validators: { onChange: z.object({ setId: resourceSetId, roleId: managementRoleId }) },
    onSubmit: async ({ value }) => {
      if (!resolution || resolution.resource_set_id !== value.setId) return;
      setMessage(null);
      const input = {
        role_id: value.roleId,
        resource_set_id: value.setId,
        expected_resource_set_revision: resolution.revision,
      };
      try {
        const result = group
          ? await grantManagementGroupRole({
              data: { tenantId, input: { ...input, group_id: subjectId } },
            })
          : await grantManagementUserRole({
              data: { tenantId, input: { ...input, user_id: subjectId } },
            });
        setMessage(result.error ?? "Role assigned over the reviewed resource set.");
        if (!result.error) {
          form.reset();
          setResolution(null);
          await onGranted();
        }
      } catch {
        setMessage("Unable to assign this role. Refresh the resource preview and try again.");
      }
    },
  });
  // A generation ref prevents a slow response from replacing a newer selection.
  const [requests] = useState(() => ({ current: 0 }));
  return (
    <section className="space-y-4 rounded-xl border bg-card p-6">
      <h2 className="text-xl font-semibold">Assign Management Role</h2>
      <p className="text-sm text-muted-foreground">
        Choose and review an explicit resource set before assigning authority. Membership alone does
        not grant a role.
      </p>
      {!choices && (
        <Button
          variant="outline"
          disabled={loading}
          onClick={async () => {
            setLoading(true);
            setMessage(null);
            try {
              setChoices(await getManagementRoles({ data: { tenantId } }));
            } catch {
              setMessage(
                "Unable to load assignable roles and resource sets. Check your permissions.",
              );
            } finally {
              setLoading(false);
            }
          }}
        >
          {loading ? "Loading…" : "Choose Role and Resource Set"}
        </Button>
      )}
      {choices && (
        <form
          className="max-w-xl space-y-5"
          onSubmit={(event) => {
            event.preventDefault();
            void form.handleSubmit();
          }}
        >
          <FieldGroup>
            <form.Field name="setId">
              {(field) => (
                <ChoiceField
                  label="Resource Set"
                  value={field.state.value}
                  options={choices.sets.map((set) => [set.id, set.name])}
                  errors={field.state.meta.errors}
                  onChange={async (setId) => {
                    field.handleChange(setId);
                    form.setFieldValue("roleId", "");
                    setResolution(null);
                    setMessage(null);
                    const request = ++requests.current;
                    setGeneration(request);
                    setLoading(true);
                    try {
                      const result = await resolveResourceSet({ data: { tenantId, setId } });
                      if (requests.current === request) setResolution(result);
                    } catch {
                      if (requests.current === request)
                        setMessage(
                          "Unable to resolve this resource set. Select it again or refresh.",
                        );
                    } finally {
                      if (requests.current === request) setLoading(false);
                    }
                  }}
                />
              )}
            </form.Field>
            {resolution && (
              <div role="status" className="space-y-2 rounded-lg border p-4">
                <p>Reviewed revision: {resolution.revision}</p>
                <p>
                  {resolution.realm_ids.length} Realms · {resolution.client_ids.length} Clients ·{" "}
                  {resolution.group_ids.length} Groups
                </p>
                <p className="break-all">Realms: {resolution.realm_ids.join(", ") || "None"}</p>
                <p className="break-all">Clients: {resolution.client_ids.join(", ") || "None"}</p>
                <p className="break-all">Groups: {resolution.group_ids.join(", ") || "None"}</p>
                <p>
                  {resolution.widens_with_new_resources
                    ? "Includes every current and future resource of the selected kinds."
                    : "Covers only the selected resources."}
                </p>
              </div>
            )}
            {resolution && (
              <form.Field name="roleId">
                {(field) => (
                  <ChoiceField
                    label="Management Role"
                    value={field.state.value}
                    onChange={field.handleChange}
                    options={choices.roles
                      .filter((role) => !role.permits_platform_scope)
                      .map((role) => [
                        role.id,
                        `${role.name} · ${role.permissions.length} Permissions`,
                      ])}
                    errors={field.state.meta.errors}
                  />
                )}
              </form.Field>
            )}
          </FieldGroup>
          <form.Subscribe selector={(state) => state.values.roleId}>
            {(roleId) => {
              const role = choices.roles.find((role) => role.id === roleId);
              return role ? (
                <div className="space-y-2">
                  <h3 className="font-medium">Permissions to Assign</h3>
                  <ul>
                    {role.permissions.map((code) => (
                      <li key={code}>
                        {choices.catalog.find((permission) => permission.code === code)?.title ??
                          code}{" "}
                        · {code}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null;
            }}
          </form.Subscribe>
          <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
            {([canSubmit, pending]) => (
              <Button
                type="submit"
                disabled={
                  !canSubmit || pending || loading || !resolution || generation !== requests.current
                }
              >
                {pending ? "Assigning…" : "Assign Role"}
              </Button>
            )}
          </form.Subscribe>
        </form>
      )}
      {message && <p role="status">{message}</p>}
    </section>
  );
}
