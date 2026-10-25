import { createFileRoute } from "@tanstack/react-router";
import { getTenant } from "@/server/realm.functions";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { Button } from "@auth360/identity-core-ui/components/button";
export const Route = createFileRoute("/tenants/$tenantId/settings")({
  loader: ({ params }) => getTenant({ data: params }),
  component: TenantSettings,
});
function TenantSettings() {
  const data = Route.useLoaderData();
  const base = `/tenants/${data.tenant.tenant_id}`;
  return (
    <ConsoleShell data={data.console}>
      <header className="space-y-2">
        <h1 className="text-3xl font-semibold">Tenant settings</h1>
        <p className="text-muted-foreground">
          Manage administration and access for {data.tenant.name}. Application authentication is
          configured separately in each Realm.
        </p>
      </header>
      <section className="space-y-3 rounded-xl border bg-card p-6">
        <h2 className="text-lg font-semibold">Tenant details</h2>
        <dl className="grid gap-2 text-sm">
          <dt className="text-muted-foreground">Name</dt>
          <dd>{data.tenant.name}</dd>
          <dt className="text-muted-foreground">Your membership</dt>
          <dd>{data.tenant.membership_role}</dd>
        </dl>
        <CopyValue value={data.tenant.tenant_id} label="Tenant ID" />
      </section>
      <div className="grid gap-4 md:grid-cols-2">
        {[
          [
            "Administrators",
            "Invite people who manage this Tenant and review their membership.",
            "users",
            "Manage administrators",
          ],
          [
            "Management groups",
            "Organize administrators into groups to manage shared access.",
            "groups",
            "Manage groups",
          ],
          [
            "Resource sets",
            "Define which Tenant resources a management role can act on.",
            "resource-sets",
            "Manage resource sets",
          ],
          [
            "Management roles",
            "Configure administration permissions and their resource-set bindings.",
            "roles",
            "Manage roles",
          ],
        ].map(([title, description, path, label]) => (
          <section key={path} className="space-y-3 rounded-xl border bg-card p-6">
            <h2 className="text-lg font-semibold">{title}</h2>
            <p className="text-sm text-muted-foreground">{description}</p>
            <Button asChild variant="outline">
              <a href={`${base}/${path}`}>{label}</a>
            </Button>
          </section>
        ))}
      </div>
    </ConsoleShell>
  );
}
