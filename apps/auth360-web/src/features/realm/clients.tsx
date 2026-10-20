import { ConsoleShell } from "@/components/console-shell";
import { RealmBreadcrumb } from "@/components/realm-breadcrumb";
import { CopyValue } from "@/components/copy-value";
import { Badge } from "@/components/ui/badge";
import { ClientForm } from "./client-form";
import { getClients, createClient } from "@/server/client.functions";
import { realmHref, applicationTypes } from "@/lib/client-schema";

export function Clients({ data }: { data: Awaited<ReturnType<typeof getClients>> }) {
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const base = realmHref(scope);
  return (
    <ConsoleShell data={data.console}>
      <RealmBreadcrumb
        console={data.console}
        tenantId={data.tenantId}
        realm={data.summary.realm}
        current="OAuth Clients"
      />
      <header className="space-y-2">
        <h1 className="text-3xl font-semibold">OAuth Clients</h1>
        <p className="text-muted-foreground">
          Applications connected to {data.summary.realm.name}.
        </p>
      </header>
      {data.clients.length === 0 ? (
        <p>No Clients yet. Create a Client to connect an application.</p>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {data.clients.map((client) => (
            <div key={client.id} className="space-y-3 rounded-xl border bg-card p-6">
              <div className="flex items-center justify-between gap-3">
                <h2 className="text-xl font-semibold">
                  <a href={`${base}/clients/${client.id}`}>{client.name}</a>
                </h2>
                <Badge variant="secondary">{client.status}</Badge>
              </div>
              <p className="text-sm text-muted-foreground">
                {applicationTypes[client.application_type]}
              </p>
              <CopyValue value={client.id} label={`${client.name} Client ID`} />
            </div>
          ))}
        </div>
      )}
      {data.canManage && (
        <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Create Client</h2>
          <ClientForm
            onSubmit={async (input) => {
              const result = await createClient({ data: { scope, input } });
              if (result.id) window.location.assign(`${base}/clients/${result.id}`);
              return result;
            }}
          />
        </section>
      )}
    </ConsoleShell>
  );
}
