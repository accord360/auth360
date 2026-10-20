import { createFileRoute, redirect } from "@tanstack/react-router";
import { getConsole } from "@/server/console.functions";
import { ConsoleShell } from "@/components/console-shell";

export const Route = createFileRoute("/tenants/")({
  loader: async () => {
    const data = await getConsole();
    if (data.mode === "standalone") throw redirect({ href: `/realm/${data.realmId}` });
    return data;
  },
  component: Tenants,
});

function Tenants() {
  const data = Route.useLoaderData();
  return (
    <ConsoleShell data={data}>
      <h1 className="text-3xl font-semibold">Tenants</h1>
      <p className="text-muted-foreground">
        Open a Tenant to manage its Realms. Use Active Tenant to change your session context.
      </p>
      {data.mode === "standalone" ? (
        <p>
          This deployment administers one Realm. <a href={`/realm/${data.realmId}`}>Open Realm</a>
        </p>
      ) : data.tenants.length === 0 ? (
        <p>No active Tenant mappings are available.</p>
      ) : (
        <div className="grid gap-5 md:grid-cols-2">
          {data.tenants.map((tenant) => (
            <a
              className="rounded-xl border bg-card p-6"
              key={tenant.mapping_id}
              href={`/tenants/${tenant.tenant_id}`}
            >
              <h2 className="text-xl font-semibold">{tenant.name}</h2>
              <p className="mt-2 text-muted-foreground">{tenant.membership_role}</p>
            </a>
          ))}
        </div>
      )}
    </ConsoleShell>
  );
}
