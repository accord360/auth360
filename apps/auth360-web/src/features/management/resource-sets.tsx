import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { z } from "zod";
import { ConsoleShell } from "@/components/console-shell";
import { TextField, ChoiceField } from "@/components/form-fields";
import { FieldGroup, FieldError } from "@/components/ui/field";
import { Button } from "@/components/ui/button";
import { CopyValue } from "@/components/copy-value";
import { resourceSetInput, resourceSelector } from "@/lib/management-schema";
import {
  getResourceSets,
  createResourceSet,
  updateResourceSet,
  deleteResourceSet,
  deleteManagementRole,
  resolveResourceSet,
} from "@/server/management.functions";
import { CustomRoleForm } from "./custom-role";
type Selector = z.infer<typeof resourceSelector>;
type Set = Awaited<ReturnType<typeof getResourceSets>>["sets"][number];
const selectorDraft = z.object({
  kind: z.enum(["tenant", "realm", "client", "group"]),
  selector: z.enum(["exact", "all_of_kind"]),
  realm_id: z.string(),
  client_id: z.string(),
  group_id: z.string(),
});
function normalize(value: z.infer<typeof selectorDraft>): Selector {
  return {
    kind: value.kind,
    selector: value.selector,
    realm_id:
      value.selector === "exact" && ["realm", "client"].includes(value.kind)
        ? value.realm_id
        : undefined,
    client_id: value.selector === "exact" && value.kind === "client" ? value.client_id : undefined,
    group_id: value.selector === "exact" && value.kind === "group" ? value.group_id : undefined,
  };
}
const validDraft = selectorDraft.superRefine((value, context) => {
  const result = resourceSelector.safeParse(normalize(value));
  if (!result.success)
    for (const issue of result.error.issues)
      context.addIssue({ code: "custom", path: issue.path, message: issue.message });
});
function SelectorBuilder({ onAdd }: { onAdd: (selector: Selector) => void }) {
  const form = useForm({
    defaultValues: {
      kind: "realm" as Selector["kind"],
      selector: "exact" as Selector["selector"],
      realm_id: "",
      client_id: "",
      group_id: "",
    },
    validators: { onChange: validDraft },
    onSubmit: ({ value }) => {
      onAdd(resourceSelector.parse(normalize(value)));
      form.reset();
    },
  });
  return (
    <form
      className="space-y-4 rounded-lg border p-4"
      onSubmit={(event) => {
        event.preventDefault();
        void form.handleSubmit();
      }}
    >
      <h3 className="font-semibold">Add Resource Coverage</h3>
      <FieldGroup>
        <form.Field name="kind">
          {(field) => (
            <ChoiceField
              label="Resource Kind"
              value={field.state.value}
              onChange={(value) => {
                field.handleChange(value as Selector["kind"]);
                form.setFieldValue("realm_id", "");
                form.setFieldValue("client_id", "");
                form.setFieldValue("group_id", "");
              }}
              options={[
                ["tenant", "Tenant"],
                ["realm", "Realm"],
                ["client", "Client"],
                ["group", "Management Group"],
              ]}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
        <form.Field name="selector">
          {(field) => (
            <ChoiceField
              label="Resource Selector"
              value={field.state.value}
              onChange={(value) => {
                field.handleChange(value as Selector["selector"]);
                form.setFieldValue("realm_id", "");
                form.setFieldValue("client_id", "");
                form.setFieldValue("group_id", "");
              }}
              options={[
                ["exact", "One Exact Resource"],
                ["all_of_kind", "All Current and Future Resources of This Kind"],
              ]}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
        <form.Subscribe selector={(state) => [state.values.kind, state.values.selector] as const}>
          {([kind, selector]) =>
            selector === "all_of_kind" ? (
              <p role="status">
                This selection includes every current and future {kind} in the Tenant.
              </p>
            ) : (
              <>
                {(kind === "realm" || kind === "client"
                  ? ["realm_id" as const, ...(kind === "client" ? ["client_id" as const] : [])]
                  : kind === "group"
                    ? ["group_id" as const]
                    : []
                ).map((name) => (
                  <form.Field key={name} name={name}>
                    {(field) => (
                      <TextField
                        label={
                          name === "realm_id"
                            ? "Exact Realm ID"
                            : name === "client_id"
                              ? "Exact Client ID"
                              : "Exact Management Group ID"
                        }
                        value={field.state.value}
                        onChange={(event) => field.handleChange(event.target.value)}
                        onBlur={field.handleBlur}
                        errors={field.state.meta.errors}
                      />
                    )}
                  </form.Field>
                ))}
              </>
            )
          }
        </form.Subscribe>
      </FieldGroup>
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, pending]) => (
          <Button type="submit" variant="outline" disabled={!canSubmit || pending}>
            Add Coverage Selector
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
function ResourceSetForm({ tenantId, set }: { tenantId: string; set?: Set }) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: {
      name: set?.name ?? "",
      description: set?.description ?? "",
      resources: (set?.resources ?? []) as Selector[],
    },
    validators: { onChange: resourceSetInput },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = set
          ? await updateResourceSet({
              data: {
                tenantId,
                setId: set.id,
                input: { ...value, expected_revision: set.revision },
              },
            })
          : await createResourceSet({ data: { tenantId, input: value } });
        setMessage(
          result.error ??
            "Resource set saved. Review a role and assign it explicitly to a User or Group.",
        );
        if (!result.error) {
          if (!set) form.reset();
          await router.invalidate();
        }
      } catch {
        setMessage("Unable to save this resource set. Try again.");
      }
    },
  });
  return (
    <div className="space-y-5">
      <SelectorBuilder
        onAdd={(selector) =>
          form.setFieldValue("resources", [...form.state.values.resources, selector])
        }
      />
      <form
        className="space-y-5"
        onSubmit={(event) => {
          event.preventDefault();
          void form.handleSubmit();
        }}
      >
        <FieldGroup>
          {(["name", "description"] as const).map((name) => (
            <form.Field key={name} name={name}>
              {(field) => (
                <TextField
                  label={name === "name" ? "Resource Set Name" : "Resource Set Description"}
                  value={field.state.value}
                  onChange={(event) => field.handleChange(event.target.value)}
                  onBlur={field.handleBlur}
                  errors={field.state.meta.errors}
                />
              )}
            </form.Field>
          ))}
          <form.Field name="resources">
            {(field) => (
              <fieldset className="space-y-3">
                <legend className="mb-3 font-medium">Selected Resource Coverage</legend>
                {field.state.value.length === 0 && <p>Add an explicit coverage selector above.</p>}
                {field.state.value.map((selector, index) => (
                  <div
                    key={`${index}:${selector.kind}:${selector.selector}`}
                    className="space-y-2 rounded-lg border p-4"
                  >
                    <p className="break-all">
                      {selector.kind} ·{" "}
                      {selector.selector === "all_of_kind"
                        ? "Every current and future resource"
                        : `Exact: ${selector.client_id ?? selector.realm_id ?? selector.group_id ?? "this Tenant"}`}
                    </p>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() =>
                        field.handleChange(
                          field.state.value.filter((_, position) => position !== index),
                        )
                      }
                    >
                      Remove Coverage {index + 1}
                    </Button>
                  </div>
                ))}
                <FieldError errors={field.state.meta.errors} />
              </fieldset>
            )}
          </form.Field>
        </FieldGroup>
        {message && <p role="status">{message}</p>}
        <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
          {([canSubmit, pending]) => (
            <Button type="submit" disabled={!canSubmit || pending}>
              {pending ? "Saving…" : set ? "Save Resource Set" : "Create Resource Set"}
            </Button>
          )}
        </form.Subscribe>
      </form>
    </div>
  );
}
function Resolution({ tenantId, setId }: { tenantId: string; setId: string }) {
  const [value, setValue] = useState<Awaited<ReturnType<typeof resolveResourceSet>> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  return (
    <div className="space-y-3">
      <Button
        variant="outline"
        disabled={pending}
        onClick={async () => {
          setPending(true);
          setValue(null);
          setError(null);
          try {
            setValue(await resolveResourceSet({ data: { tenantId, setId } }));
          } catch {
            setError("Unable to resolve this resource set. Try again.");
          } finally {
            setPending(false);
          }
        }}
      >
        {pending ? "Resolving…" : "Preview Resource Coverage"}
      </Button>
      {value && (
        <div role="status" className="space-y-2 break-all">
          <p>Revision {value.revision}</p>
          <p>Realms: {value.realm_ids.join(", ") || "None"}</p>
          <p>Clients: {value.client_ids.join(", ") || "None"}</p>
          <p>Groups: {value.group_ids.join(", ") || "None"}</p>
          <p>
            {value.widens_with_new_resources
              ? "Covers current and future resources of the selected kinds."
              : "Covers only the selected exact resources."}
          </p>
        </div>
      )}
      {error && <p role="alert">{error}</p>}
    </div>
  );
}
export function ResourceSets({ data }: { data: Awaited<ReturnType<typeof getResourceSets>> }) {
  return <ResourceSetsContent key={data.tenant.tenant_id} data={data} />;
}
function ResourceSetsContent({ data }: { data: Awaited<ReturnType<typeof getResourceSets>> }) {
  const router = useRouter();
  const tenantId = data.tenant.tenant_id;
  const canManage = data.permissions.includes("resource:write");
  const canManageRoles = data.permissions.includes("role:write");
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const remove = async (perform: () => Promise<{ error: string | null }>) => {
    setPending(true);
    setMessage(null);
    try {
      const result = await perform();
      setMessage(result.error ?? "Removed.");
      if (!result.error) await router.invalidate();
    } catch {
      setMessage("Unable to remove this item. Try again.");
    } finally {
      setPending(false);
    }
  };
  return (
    <ConsoleShell data={data.console}>
      <a href={`/tenants/${tenantId}`}>Back to Tenant</a>
      <h1 className="text-3xl font-semibold">Resource Sets and Management Roles</h1>
      <p>
        Define explicit coverage, compose a role, then assign the role over that resource set from a
        Management User or Group. This grants no Realm application identity.
      </p>
      {canManage && (
        <section className="max-w-2xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Create Resource Set</h2>
          <ResourceSetForm tenantId={tenantId} />
        </section>
      )}
      {data.sets.length === 0 && <p>No resource sets yet.</p>}
      {data.sets.map((set) => (
        <section key={set.id} className="space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">{set.name}</h2>
          <CopyValue value={set.id} label="Resource Set ID" />
          <p>
            {set.built_in ? "Built-in; read-only" : "Custom resource set"} · Revision {set.revision}
          </p>
          <Resolution key={set.revision} tenantId={tenantId} setId={set.id} />
          <ul className="space-y-2">
            {set.resources.map((selector, index) => (
              <li className="break-all" key={`${index}:${selector.kind}`}>
                {selector.kind} · {selector.selector} ·{" "}
                {selector.realm_id ?? selector.group_id ?? ""} {selector.client_id ?? ""}
              </li>
            ))}
          </ul>
          {canManage && !set.built_in && (
            <div className="max-w-2xl space-y-5">
              <ResourceSetForm key={set.revision} tenantId={tenantId} set={set} />
              <Button
                variant="destructive"
                disabled={pending}
                onClick={() => {
                  if (
                    window.confirm(
                      `Delete ${set.name}? A set referenced by current or historical grants cannot be deleted.`,
                    )
                  )
                    void remove(() => deleteResourceSet({ data: { tenantId, setId: set.id } }));
                }}
              >
                Delete {set.name} Resource Set
              </Button>
            </div>
          )}
        </section>
      ))}
      {canManageRoles && (
        <section className="max-w-2xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Create Custom Management Role</h2>
          <CustomRoleForm tenantId={tenantId} catalog={data.catalog} />
        </section>
      )}
      <h2 className="text-2xl font-semibold">Management Roles</h2>
      {data.roles.map((role) => (
        <section key={role.id} className="space-y-4 rounded-xl border bg-card p-6">
          <h3 className="text-xl font-semibold">{role.name}</h3>
          <p>
            {role.code} · Version {role.version} ·{" "}
            {role.built_in ? "Built-in; read-only" : "Custom"}
          </p>
          <ul>
            {role.permissions.map((code) => (
              <li key={code}>
                {data.catalog.find((permission) => permission.code === code)?.title ?? code} ·{" "}
                {code}
              </li>
            ))}
          </ul>
          {canManageRoles && !role.built_in && (
            <div className="max-w-2xl space-y-5">
              <CustomRoleForm
                key={role.version}
                tenantId={tenantId}
                catalog={data.catalog}
                role={role}
              />
              <Button
                variant="destructive"
                disabled={pending}
                onClick={() => {
                  if (
                    window.confirm(
                      `Delete ${role.name}? A role referenced by current or historical grants cannot be deleted.`,
                    )
                  )
                    void remove(() =>
                      deleteManagementRole({ data: { tenantId, roleId: role.id } }),
                    );
                }}
              >
                Delete {role.name} Management Role
              </Button>
            </div>
          )}
        </section>
      ))}
      {message && <p role="status">{message}</p>}
    </ConsoleShell>
  );
}
