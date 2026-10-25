import { toast } from "sonner";
import { UnsavedChanges } from "@/components/unsaved-changes";
import { FormFailure } from "@auth360/identity-core-ui/components/form-failure";
import { ResourceDirectory } from "@/components/resource-directory";
import { getTenant } from "@/server/realm.functions";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { Link, useRouter } from "@tanstack/react-router";
import { z } from "zod";
import { ConsoleShell } from "@/components/console-shell";
import { TextField, ChoiceField } from "@auth360/identity-core-ui/components/form-fields";
import { FieldGroup, FieldError } from "@auth360/identity-core-ui/components/field";
import { Button } from "@auth360/identity-core-ui/components/button";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { resourceSetInput, resourceSelector } from "@/lib/management-schema";
import {
  getResourceSets,
  getResourceSetDirectory,
  getResourceSet,
  createResourceSet,
  updateResourceSet,
  deleteResourceSet,
  resolveResourceSet,
} from "@/server/management.functions";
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
  const [expectedRevision] = useState(set?.revision);
  const [conflict, setConflict] = useState(false);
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
                input: { ...value, expected_revision: expectedRevision! },
              },
            })
          : await createResourceSet({ data: { tenantId, input: value } });
        setMessage(result.error);
        setConflict("conflict" in result && result.conflict === true);
        if (!result.error) {
          toast.success("Changes saved.");
          form.reset(value);
          await router.invalidate();
          await router.navigate({
            to: String(`/tenants/${tenantId}/resource-sets/${set?.id ?? result.result!.id}`),
          });
        }
      } catch {
        setMessage("Unable to save this resource set. Try again.");
      }
    },
  });
  return (
    <div className="space-y-5">
      <UnsavedChanges isDirty={() => form.store.state.isDirty} />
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
            <Button type="submit" disabled={!canSubmit || pending}>
              {pending ? "Saving…" : set ? "Save Resource Set" : "Create Resource Set"}
            </Button>
          )}
        </form.Subscribe>
        <Button asChild variant="outline">
          <Link to={String(`/tenants/${tenantId}/resource-sets${set ? `/${set.id}` : ""}`)}>
            Cancel
          </Link>
        </Button>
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

export function ResourceSets({
  data,
}: {
  data: Awaited<ReturnType<typeof getResourceSetDirectory>>;
}) {
  const base = `/tenants/${data.tenant.tenant_id}/resource-sets`;
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={`${base}:${JSON.stringify(data.query)}`}
        title="Resource Sets"
        base={base}
        query={data.query}
        items={data.directory.items}
        nextCursor={data.directory.next_cursor}
        canCreate={data.permissions.includes("resource:write")}
        createLabel="Create Resource Set"
        statusFilter={false}
        columns={[
          { label: "Type", cell: (set) => (set.built_in ? "Built-in; read-only" : "Custom") },
          { label: "Revision", cell: (set) => set.revision },
          { label: "Coverage", cell: (set) => set.resources.length },
        ]}
      />
      <Link className="underline" to={String(`/tenants/${data.tenant.tenant_id}/roles`)}>
        Management Roles
      </Link>
    </ConsoleShell>
  );
}
export function ResourceSetEditor({
  data,
}: {
  data: Awaited<ReturnType<typeof getTenant>> | Awaited<ReturnType<typeof getResourceSet>>;
}) {
  const set = "set" in data ? data.set : undefined;
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">{set ? `Edit ${set.name}` : "Create Resource Set"}</h1>
      <section className="max-w-2xl rounded-xl border bg-card p-6">
        <ResourceSetForm
          key={`${data.tenant.tenant_id}:${set?.id ?? "new"}`}
          tenantId={data.tenant.tenant_id}
          set={set}
        />
      </section>
    </ConsoleShell>
  );
}
export function ResourceSetDetail({ data }: { data: Awaited<ReturnType<typeof getResourceSet>> }) {
  return <ResourceSetDetailContent key={`${data.tenant.tenant_id}:${data.set.id}`} data={data} />;
}
function ResourceSetDetailContent({ data }: { data: Awaited<ReturnType<typeof getResourceSet>> }) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const set = data.set;
  const base = `/tenants/${data.tenant.tenant_id}/resource-sets`;
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">{set.name}</h1>
      <CopyValue value={set.id} label="Resource Set ID" />
      <p>{set.description}</p>
      <p>
        Resource Sets define coverage. Choose a{" "}
        <Link className="underline" to={String(`/tenants/${data.tenant.tenant_id}/roles`)}>
          management Role
        </Link>
        , then assign it to a{" "}
        <Link className="underline" to={String(`/tenants/${data.tenant.tenant_id}/users`)}>
          User
        </Link>{" "}
        or{" "}
        <Link className="underline" to={String(`/tenants/${data.tenant.tenant_id}/groups`)}>
          Group
        </Link>{" "}
        over this Resource Set.
      </p>
      <p>
        {set.built_in ? "Built-in; read-only" : "Custom resource set"} · Revision {set.revision}
      </p>
      <Resolution key={set.revision} tenantId={data.tenant.tenant_id} setId={set.id} />
      <ul>
        {set.resources.map((selector, index) => (
          <li key={index}>
            {selector.kind} · {selector.selector} · {selector.realm_id ?? selector.group_id ?? ""}{" "}
            {selector.client_id ?? ""}
          </li>
        ))}
      </ul>
      {!set.built_in && data.permissions.includes("resource:write") && (
        <div className="flex gap-3">
          <Button asChild variant="outline">
            <Link to={String(`${base}/${set.id}/edit`)}>Edit Resource Set</Link>
          </Button>
          <Button
            variant="destructive"
            disabled={pending}
            onClick={async () => {
              if (
                !window.confirm(
                  `Delete ${set.name}? A set referenced by current or historical grants cannot be deleted.`,
                )
              )
                return;
              setPending(true);
              try {
                const result = await deleteResourceSet({
                  data: { tenantId: data.tenant.tenant_id, setId: set.id },
                });
                setMessage(result.error);
                if (!result.error) {
                  await router.navigate({ to: base });
                  await router.invalidate();
                }
              } catch {
                setMessage("Unable to delete this resource set. Try again.");
              } finally {
                setPending(false);
              }
            }}
          >
            Delete {set.name} Resource Set
          </Button>
        </div>
      )}
      {message && <p role="alert">{message}</p>}
    </ConsoleShell>
  );
}
