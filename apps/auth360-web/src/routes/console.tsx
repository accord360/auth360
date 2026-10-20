import { createFileRoute } from "@tanstack/react-router";
import { ShieldCheck } from "lucide-react";
import { getConsole } from "@/server/console.functions";
import { Button } from "@/components/ui/button";
import { ThemeControls } from "@/components/theme-controls";

export const Route = createFileRoute("/console")({
  loader: () => getConsole(),
  component: Console,
});

function Console() {
  const data = Route.useLoaderData();
  return (
    <div className="min-h-screen">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b bg-card px-6 py-4">
        <a href="/" className="flex items-center gap-3 font-bold">
          <img src="/lock.png" alt="" width="30" height="30" />
          Auth360
        </a>
        <div className="flex items-center gap-4">
          <span className="text-sm text-muted-foreground">
            {data.identity.identifier ?? data.identity.displayName}
          </span>
          <ThemeControls />
          <Button variant="outline" asChild>
            <a href="/logout">Log Out</a>
          </Button>
        </div>
      </header>
      <main className="mx-auto max-w-6xl space-y-8 px-6 py-10">
        <section className="rounded-xl border bg-card p-8">
          <ShieldCheck className="mb-4 size-8 text-accent-strong" />
          <h1 className="text-3xl font-semibold">Management Console</h1>
          <p className="mt-3 text-muted-foreground">
            Welcome, {data.identity.displayName}. Manage your{" "}
            {data.mode === "standalone" ? "Realm" : "Tenants and Realms"}.
          </p>
        </section>
        {data.mode === "standalone" ? (
          <Button asChild>
            <a href={`/realm/${data.realmId}`}>Open Realm</a>
          </Button>
        ) : (
          <section>
            <h2 className="mb-5 text-xl font-semibold">Your Tenants</h2>
            {data.tenants.length === 0 ? (
              <p className="text-muted-foreground">
                No Tenant mappings are available for this management User.
              </p>
            ) : (
              <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-3">
                {data.tenants.map((tenant) => (
                  <a
                    href={`/tenants/${tenant.tenant_id}`}
                    key={tenant.mapping_id}
                    className="rounded-xl border bg-card p-6 transition-shadow hover:shadow-md"
                  >
                    <h3 className="text-lg font-semibold">{tenant.name}</h3>
                    <p className="mt-2 text-sm text-muted-foreground">{tenant.membership_role}</p>
                  </a>
                ))}
              </div>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
