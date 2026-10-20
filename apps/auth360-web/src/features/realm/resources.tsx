import { useRouter } from "@tanstack/react-router";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { ResourceSettings } from "./resource-settings";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@/components/copy-value";
import { PairForm } from "@/components/pair-form";
import { realmHref } from "@/lib/client-schema";
import { resourceInput, scopeInput } from "@/lib/resource-schema";
import {
  getResources,
  getResource,
  createResource,
  createScope,
  updateScope,
  deleteScope,
  deleteResource,
} from "@/server/resource.functions";

export function Resources({ data }: { data: Awaited<ReturnType<typeof getResources>> }) {
  return (
    <ResourcesContent
      key={`${data.tenantId ?? "standalone"}:${data.summary.realm.id}`}
      data={data}
    />
  );
}
function ResourcesContent({ data }: { data: Awaited<ReturnType<typeof getResources>> }) {
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const base = realmHref(scope);
  return (
    <ConsoleShell data={data.console}>
      <a href={base} className="text-sm text-muted-foreground">
        Back to Realm
      </a>
      <h1 className="text-3xl font-semibold">Resource Servers</h1>
      {data.resources.length === 0 ? (
        <p>No Resource Servers yet.</p>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {data.resources.map((resource) => (
            <div key={resource.id} className="space-y-3 rounded-xl border bg-card p-6">
              <h2 className="text-xl font-semibold">
                <a href={`${base}/resources/${resource.id}`}>{resource.name}</a>
              </h2>
              <CopyValue value={resource.audience} label={`${resource.name} Audience`} />
              <p className="text-sm">
                {resource.scopes.length} Scopes · {resource.status}
              </p>
            </div>
          ))}
        </div>
      )}
      {data.canManage && (
        <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Create Resource Server</h2>
          <PairForm
            nameLabel="Resource Name"
            valueLabel="Audience"
            nameSchema={resourceInput.shape.name}
            valueSchema={resourceInput.shape.audience}
            submitLabel="Create Resource Server"
            onSubmit={async ({ name, value }) => {
              const result = await createResource({
                data: { scope, input: { name, audience: value } },
              });
              if (result.id) window.location.assign(`${base}/resources/${result.id}`);
              return result;
            }}
          />
        </section>
      )}
    </ConsoleShell>
  );
}
export function ResourceDetail({ data }: { data: Awaited<ReturnType<typeof getResource>> }) {
  return <ResourceDetailContent key={`${data.summary.realm.id}:${data.resource.id}`} data={data} />;
}
function ResourceDetailContent({ data }: { data: Awaited<ReturnType<typeof getResource>> }) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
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
      <a href={`${realmHref(scope)}/resources`} className="text-sm text-muted-foreground">
        Back to Resource Servers
      </a>
      <h1 className="text-3xl font-semibold">{data.resource.name}</h1>
      <CopyValue value={data.resource.audience} label="Audience" />
      <CopyValue value={data.resource.id} label="Resource Server ID" />
      {data.canManage && (
        <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Resource Settings</h2>
          <ResourceSettings
            key={data.resource.config_revision}
            scope={scope}
            resource={data.resource}
          />
        </section>
      )}
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Scopes</h2>
        {data.resource.scopes.length === 0 ? (
          <p>No scopes defined.</p>
        ) : (
          data.resource.scopes.map((item) => (
            <div key={item.id}>
              <h3 className="font-medium">{item.name}</h3>
              <p className="text-sm text-muted-foreground">{item.description}</p>
              {data.canManage && (
                <div className="mt-4 max-w-xl space-y-4">
                  <PairForm
                    key={`${item.name}:${item.description}`}
                    nameLabel="Edit Scope Name"
                    valueLabel="Edit Scope Description"
                    nameSchema={scopeInput.shape.name}
                    valueSchema={scopeInput.shape.description}
                    initialValues={{ name: item.name, value: item.description }}
                    submitLabel="Save Scope"
                    onSubmit={async ({ name, value }) => {
                      const result = await updateScope({
                        data: {
                          scope,
                          resourceId: data.resource.id,
                          scopeId: item.id,
                          input: { name, description: value },
                        },
                      });
                      if (!result.error) await router.invalidate();
                      return result;
                    }}
                  />
                  <Button
                    variant="destructive"
                    disabled={pending}
                    onClick={() => {
                      if (!window.confirm(`Delete ${item.name}? Revoke all Client grants first.`))
                        return;
                      void remove(() =>
                        deleteScope({
                          data: { scope, resourceId: data.resource.id, scopeId: item.id },
                        }),
                      );
                    }}
                  >
                    Delete {item.name}
                  </Button>
                </div>
              )}
            </div>
          ))
        )}
      </section>
      {data.canManage && (
        <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Create Scope</h2>
          <PairForm
            nameLabel="Scope Name"
            valueLabel="Description"
            nameSchema={scopeInput.shape.name}
            valueSchema={scopeInput.shape.description}
            submitLabel="Create Scope"
            onSubmit={async ({ name, value }) => {
              const result = await createScope({
                data: { scope, resourceId: data.resource.id, input: { name, description: value } },
              });
              if (!result.error) await router.invalidate();
              return result;
            }}
          />
        </section>
      )}
      {message && <p role="status">{message}</p>}
      {data.canManage && (
        <Button
          variant="destructive"
          disabled={pending}
          onClick={() => {
            if (!window.confirm(`Delete ${data.resource.name}? Remove all scopes first.`)) return;
            void remove(async () => {
              const result = await deleteResource({
                data: { scope, resourceId: data.resource.id },
              });
              if (!result.error) window.location.assign(`${realmHref(scope)}/resources`);
              return result;
            });
          }}
        >
          Delete Resource Server
        </Button>
      )}
    </ConsoleShell>
  );
}
