import { ConsoleShell } from "@/components/console-shell";
import { Button } from "@auth360/identity-core-ui/components/button";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { realmHref } from "@/lib/client-schema";
import type { getRealm } from "@/server/realm.functions";
import { RealmNameSettings } from "./realm-name-settings";
import { RealmSecuritySettings } from "./security-settings";
export function RealmSettingsPage({ data }: { data: Awaited<ReturnType<typeof getRealm>> }) {
  const { summary } = data;
  const base = realmHref({ tenantId: data.tenantId, realmId: summary.realm.id });
  return (
    <ConsoleShell data={data.console}>
      <header className="space-y-2">
        <h1 className="text-3xl font-semibold">Realm settings</h1>
        <p className="text-muted-foreground">
          Manage authentication, token policies and connection details for {summary.realm.name}.
        </p>
      </header>
      {data.tenantId && data.canManageRealm && (
        <RealmNameSettings key={summary.realm.id} data={data} />
      )}
      <div className="grid gap-4 md:grid-cols-2">
        <section className="space-y-3 rounded-xl border bg-card p-6">
          <h2 className="text-lg font-semibold">Sign-in methods</h2>
          <p className="text-sm text-muted-foreground">
            Connect external identity providers and choose whether new users can create accounts.
          </p>
          <Button asChild variant="outline">
            <a href={`${base}/login-providers`}>Manage sign-in providers</a>
          </Button>
        </section>
        {data.canManageCustody && (
          <section className="space-y-3 rounded-xl border bg-card p-6">
            <h2 className="text-lg font-semibold">Keys and credentials</h2>
            <p className="text-sm text-muted-foreground">
              Manage signing and encryption key custody and credential lifecycle.
            </p>
            <Button asChild variant="outline">
              <a href={`${base}/secrets`}>Keys and Credentials</a>
            </Button>
          </section>
        )}
      </div>
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Connection Details</h2>
        <div>
          <p className="mb-2 text-sm text-muted-foreground">Issuer</p>
          <CopyValue value={summary.realm.issuer} label="Issuer" />
        </div>
        {summary.endpoints.map((endpoint) => (
          <div key={endpoint.code}>
            <p className="mb-1 text-sm text-muted-foreground">
              {endpoint.code.replaceAll("_", " ")}
            </p>
            {endpoint.url ? (
              <CopyValue value={endpoint.url} label={endpoint.code} />
            ) : (
              <p className="text-sm text-muted-foreground">Not Available</p>
            )}
          </div>
        ))}
      </section>
      {data.canManageRealm && (
        <RealmSecuritySettings
          key={summary.realm.revision}
          scope={{ tenantId: data.tenantId, realmId: summary.realm.id }}
          realm={summary.realm}
        />
      )}
    </ConsoleShell>
  );
}
