import { createFileRoute } from "@tanstack/react-router";
import { getTenant, createRealm } from "@/server/realm.functions";
import { ConsoleShell } from "@/components/console-shell";
import { RealmForm } from "@/features/realm/realm-form";
import { Badge } from "@/components/ui/badge";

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
      <section className="space-y-5">
        <h2 className="text-xl font-semibold">Realms</h2>
        {!data.canListRealms ? (
          <p>You do not have permission to view this Tenant's Realms.</p>
        ) : data.realms.length === 0 ? (
          <p className="rounded-xl border bg-card p-6 text-muted-foreground">
            No Realms yet. Create a Realm to connect your first application.
          </p>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {data.realms.map((realm) => (
              <a
                href={`/tenants/${tenantId}/realms/${realm.id}`}
                key={realm.id}
                className="grid gap-3 rounded-xl border bg-card p-6 transition-shadow hover:shadow-md"
              >
                <div className="flex items-start justify-between gap-3">
                  <h3 className="text-lg font-semibold">{realm.name}</h3>
                  <Badge variant="secondary">{realm.status}</Badge>
                </div>
                <p className="break-all text-sm text-muted-foreground">{realm.issuer}</p>
              </a>
            ))}
          </div>
        )}
      </section>
      {data.permissions.includes("realm:write") && (
        <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Create Realm</h2>
          <RealmForm
            onSubmit={async (value) => {
              const result = await createRealm({ data: { ...value, tenantId } });
              if (result.id) window.location.assign(`/tenants/${tenantId}/realms/${result.id}`);
              return result.error ? { error: result.error } : {};
            }}
          />
        </section>
      )}
    </ConsoleShell>
  );
}
