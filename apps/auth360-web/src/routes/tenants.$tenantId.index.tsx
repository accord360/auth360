import { OperationsPanel } from "@/components/operations-panel";
import { createFileRoute } from "@tanstack/react-router";
import { getTenant } from "@/server/realm.functions";
import { ConsoleShell } from "@/components/console-shell";
import { Link } from "@tanstack/react-router";
import { Button } from "@auth360/identity-core-ui/components/button";
import {
  Table,
  TableHeader,
  TableHead,
  TableRow,
  TableBody,
  TableCell,
} from "@auth360/identity-core-ui/components/table";
import { Badge } from "@auth360/identity-core-ui/components/badge";

export const Route = createFileRoute("/tenants/$tenantId/")({
  loader: ({ params }) => getTenant({ data: { tenantId: params.tenantId } }),
  component: Tenant,
});

function Tenant() {
  const data = Route.useLoaderData();
  const tenantId = data.tenant.tenant_id;
  return (
    <ConsoleShell data={data.console}>
      <nav aria-label="Tenant" className="flex flex-wrap gap-5 text-sm">
        <a href={`/tenants/${tenantId}/users`}>Management Users</a>
        <a href={`/tenants/${tenantId}/groups`}>Management Groups</a>
        <a href={`/tenants/${tenantId}/resource-sets`}>Resource Sets and Roles</a>
      </nav>
      <header className="space-y-2">
        <p className="text-sm text-muted-foreground">Tenant</p>
        <h1 className="text-3xl font-semibold">{data.tenant.name}</h1>
        <p className="text-muted-foreground">
          {data.tenant.member_count} Members <span aria-hidden="true">·</span>{" "}
          {data.tenant.membership_role}
        </p>
      </header>
      <OperationsPanel scope={{ tenantId }} initial={data.operations} />
      <section className="space-y-5">
        <h2 className="text-xl font-semibold">Realms</h2>
        {!data.canListRealms ? (
          <p>You do not have permission to view this Tenant's Realms.</p>
        ) : data.realms.length === 0 ? (
          <p className="rounded-xl border bg-card p-6 text-muted-foreground">
            No Realms yet. Create a Realm to connect your first application.
          </p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Issuer</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.realms.map((realm) => (
                <TableRow key={realm.id}>
                  <TableCell>
                    <Link
                      className="underline"
                      to={String(`/tenants/${tenantId}/realms/${realm.id}`)}
                    >
                      {realm.name}
                    </Link>
                  </TableCell>
                  <TableCell>{realm.issuer}</TableCell>
                  <TableCell>
                    <Badge variant="secondary">{realm.status}</Badge>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </section>
      {data.canListRealms && (
        <Button asChild variant="outline">
          <Link to={String(`/tenants/${tenantId}/realms`)}>View All Realms</Link>
        </Button>
      )}
      {data.permissions.includes("realm:write") && (
        <Button asChild>
          <Link to={String(`/tenants/${tenantId}/realms/new`)}>Create Realm</Link>
        </Button>
      )}
    </ConsoleShell>
  );
}
