import { useRef, useState } from "react";
import { Link, useRouter } from "@tanstack/react-router";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { PairForm } from "@/components/pair-form";
import { ResourceDirectory } from "@/components/resource-directory";
import { DetailActionDialog } from "@auth360/identity-core-ui/components/detail-action-dialog";
import { Button } from "@auth360/identity-core-ui/components/button";
import { realmHref } from "@/lib/client-schema";
import { scopeInput } from "@/lib/resource-schema";
import {
  getScope,
  getScopeContext,
  getScopeDirectory,
  createScope,
  updateScope,
  deleteScope,
} from "@/server/resource.functions";

export function Scopes({ data }: { data: Awaited<ReturnType<typeof getScopeDirectory>> }) {
  const base = `${realmHref({ tenantId: data.tenantId, realmId: data.summary.realm.id })}/resources/${data.resource.id}/scopes`;
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={`${base}:${JSON.stringify(data.query)}`}
        title="Scopes"
        base={base}
        query={data.query}
        items={data.directory.items}
        nextCursor={data.directory.next_cursor}
        canCreate={data.canManage}
        createLabel="Create Scope"
        statusFilter={false}
        columns={[{ label: "Description", cell: (scope) => scope.description }]}
      />
    </ConsoleShell>
  );
}
export function ScopeEditor({
  data,
  mode,
}: {
  data: Awaited<ReturnType<typeof getScopeContext>> | Awaited<ReturnType<typeof getScope>>;
  mode: "create" | "edit";
}) {
  const router = useRouter();
  const context = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const entity = "scope" in data ? data.scope : undefined;
  const base = `${realmHref(context)}/resources/${data.resource.id}/scopes`;
  const savedId = useRef(entity?.id);
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">
        {mode === "create" ? "Create Scope" : `Edit ${entity?.name}`}
      </h1>
      {entity && <CopyValue value={entity.id} label="Scope ID" />}
      <section className="max-w-2xl rounded-xl border bg-card p-6">
        <PairForm
          key={`${data.resource.id}:${entity?.id ?? "new"}`}
          nameLabel="Scope Name"
          nameReadOnly={mode === "edit"}
          valueLabel={mode === "create" ? "Description" : "Edit Scope Description"}
          nameSchema={scopeInput.shape.name}
          valueSchema={scopeInput.shape.description}
          initialValues={entity ? { name: entity.name, value: entity.description } : undefined}
          submitLabel={mode === "create" ? "Create Scope" : "Save Scope"}
          cancelHref={entity ? `${base}/${entity.id}` : base}
          onSubmit={async ({ name, value }) => {
            const input = { name, description: value };
            if (mode === "edit")
              return updateScope({
                data: {
                  scope: context,
                  resourceId: data.resource.id,
                  scopeId: entity!.id,
                  input: { description: value },
                },
              });
            const result = await createScope({
              data: { scope: context, resourceId: data.resource.id, input },
            });
            if (result.id) savedId.current = result.id;
            return result;
          }}
          onSuccess={async () => {
            await router.invalidate();
            await router.navigate({ to: String(`${base}/${entity?.id ?? savedId.current}`) });
          }}
        />
      </section>
    </ConsoleShell>
  );
}
export function ScopeDetail({ data }: { data: Awaited<ReturnType<typeof getScope>> }) {
  return <ScopeDetailContent key={`${data.resource.id}:${data.scope.id}`} data={data} />;
}
function ScopeDetailContent({ data }: { data: Awaited<ReturnType<typeof getScope>> }) {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const context = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const resourceHref = `${realmHref(context)}/resources/${data.resource.id}`;
  const base = `${resourceHref}/scopes`;
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">{data.scope.name}</h1>
      <p>{data.scope.description}</p>
      <CopyValue value={data.scope.id} label="Scope ID" />
      {data.scope.qualified_name && (
        <CopyValue value={data.scope.qualified_name} label="Qualified Scope" />
      )}
      <p className="text-muted-foreground">
        Resource Server:{" "}
        <Link className="underline" to={resourceHref}>
          {data.resource.name}
        </Link>
      </p>
      {data.canManage && (
        <div className="flex flex-wrap gap-3">
          <Button asChild variant="outline">
            <Link to={String(`${base}/${data.scope.id}/edit`)}>Edit Scope</Link>
          </Button>
          <DetailActionDialog
            action="Delete Scope"
            title="Delete Scope"
            description={`Delete ${data.scope.name}? Remove all Client and Role memberships first.`}
          >
            {(close) => (
              <>
                {error && <p role="alert">{error}</p>}
                <Button
                  variant="destructive"
                  disabled={pending}
                  onClick={async () => {
                    setPending(true);
                    setError(null);
                    try {
                      const result = await deleteScope({
                        data: {
                          scope: context,
                          resourceId: data.resource.id,
                          scopeId: data.scope.id,
                        },
                      });
                      if (result.error) setError(result.error);
                      else {
                        close();
                        await router.navigate({ to: base });
                        await router.invalidate();
                      }
                    } catch {
                      setError("Unable to delete this Scope. Try again.");
                    } finally {
                      setPending(false);
                    }
                  }}
                >
                  Confirm Delete Scope
                </Button>
              </>
            )}
          </DetailActionDialog>
        </div>
      )}
    </ConsoleShell>
  );
}
