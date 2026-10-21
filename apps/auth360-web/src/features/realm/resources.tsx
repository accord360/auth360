import { Link, useRouter } from "@tanstack/react-router";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { ResourceDirectory } from "@/components/resource-directory";
import { Badge } from "@/components/ui/badge";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@/components/copy-value";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { realmHref } from "@/lib/client-schema";
import { getResourceDirectory, getResource, deleteResource } from "@/server/resource.functions";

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
          { label: "Slug", cell: (resource) => resource.slug ?? "Not configured" },
          {
            label: "Scopes",
            cell: (resource) =>
              data.summary.resource_scopes
                .filter((scope) => scope.resource_server_id === resource.id)
                .map((scope) => scope.scope)
                .join(", ") || "No scopes",
          },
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
      <p>Resource Slug: {data.resource.slug ?? "Awaiting reviewed cutover"}</p>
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
        <h2 className="text-xl font-semibold">Scopes ({data.resource.scope_count})</h2>
        <div className="flex gap-3">
          <Button asChild variant="outline">
            <Link to={String(`${realmHref(scope)}/resources/${data.resource.id}/scopes`)}>
              View All Scopes
            </Link>
          </Button>
          {data.canManage && (
            <Button asChild>
              <Link to={String(`${realmHref(scope)}/resources/${data.resource.id}/scopes/new`)}>
                Create Scope
              </Link>
            </Button>
          )}
        </div>
        {data.scopeDirectory.items.length === 0 ? (
          <p>No scopes defined.</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Description</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.scopeDirectory.items.map((item) => (
                <TableRow key={item.id}>
                  <TableCell>
                    <Link
                      className="underline"
                      to={String(
                        `${realmHref(scope)}/resources/${data.resource.id}/scopes/${item.id}`,
                      )}
                    >
                      {item.name}
                    </Link>
                  </TableCell>
                  <TableCell>{item.description}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </section>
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
