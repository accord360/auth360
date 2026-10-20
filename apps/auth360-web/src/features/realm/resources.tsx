import { Link, useRouter } from "@tanstack/react-router";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { ResourceDirectory } from "@/components/resource-directory";
import { Badge } from "@/components/ui/badge";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@/components/copy-value";
import { PairForm } from "@/components/pair-form";
import { realmHref } from "@/lib/client-schema";
import { scopeInput } from "@/lib/resource-schema";
import {
  getResourceDirectory,
  getResource,
  createScope,
  updateScope,
  deleteScope,
  deleteResource,
} from "@/server/resource.functions";

export function Resources({ data }: { data: Awaited<ReturnType<typeof getResourceDirectory>> }) {
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={JSON.stringify(data.query)}
        title="Resource Servers"
        base={`${realmHref(scope)}/resources`}
        query={data.query}
        items={data.directory.items}
        nextCursor={data.directory.next_cursor}
        canCreate={data.canManage}
        createLabel="Create Resource Server"
        columns={[
          {
            label: "Audience",
            cell: (resource) => (
              <CopyValue value={resource.audience} label={`${resource.name} Audience`} />
            ),
          },
          {
            label: "Status",
            cell: (resource) => <Badge variant="secondary">{resource.status}</Badge>,
          },
        ]}
      />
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
      <p className="text-sm text-muted-foreground">
        Status: {data.resource.status} · DPoP:{" "}
        {data.resource.require_dpop ? "required" : "optional"}
      </p>
      {data.canManage && (
        <Button asChild variant="outline">
          <Link to={String(`${realmHref(scope)}/resources/${data.resource.id}/edit`)}>
            Edit Resource Server
          </Link>
        </Button>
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
