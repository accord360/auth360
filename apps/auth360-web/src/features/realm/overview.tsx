import { OperationsPanel } from "@/components/operations-panel";
import { realmHref } from "@/lib/client-schema";
import { useState } from "react";
import { useRouter } from "@tanstack/react-router";
import { getRealm, activateSigningKey } from "@/server/realm.functions";
import { Button } from "@/components/ui/button";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@/components/copy-value";
import { Badge } from "@/components/ui/badge";
import { RealmSecuritySettings } from "./security-settings";

export function RealmOverview({ data }: { data: Awaited<ReturnType<typeof getRealm>> }) {
  return (
    <RealmOverviewContent
      key={`${data.tenantId ?? "standalone"}:${data.summary.realm.id}`}
      data={data}
    />
  );
}
function RealmOverviewContent({ data }: { data: Awaited<ReturnType<typeof getRealm>> }) {
  const { summary } = data;
  const router = useRouter();
  const [keyError, setKeyError] = useState<string | null>(null);
  const [keyPending, setKeyPending] = useState(false);
  return (
    <ConsoleShell data={data.console}>
      <header className="space-y-3">
        {data.tenantId && (
          <a href={`/tenants/${data.tenantId}`} className="text-sm text-muted-foreground">
            Back to Tenant
          </a>
        )}
        <div className="flex items-center gap-4">
          <h1 className="text-3xl font-semibold">{summary.realm.name}</h1>
          <Badge variant="secondary">{summary.realm.status}</Badge>
        </div>
        <CopyValue value={summary.realm.id} label="Realm Identifier" />
      </header>
      {data.canManageCustody && (
        <a
          className="text-sm underline underline-offset-4"
          href={`${realmHref({ tenantId: data.tenantId, realmId: summary.realm.id })}/secrets`}
        >
          Keys and Credentials
        </a>
      )}
      <OperationsPanel
        scope={{ tenantId: data.tenantId, realmId: summary.realm.id }}
        initial={data.operations}
      />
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
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Onboarding Checklist</h2>
        {summary.checklist.map((item) => (
          <div
            className="flex items-start justify-between gap-4 border-b pb-4 last:border-0"
            key={item.code}
          >
            <div>
              <h3 className="font-medium">{item.code.replaceAll("_", " ")}</h3>
              <p className="mt-1 text-sm text-muted-foreground">{item.explanation}</p>
              {item.action === "keys" && (
                <Button
                  className="mt-3"
                  disabled={keyPending}
                  onClick={async () => {
                    setKeyPending(true);
                    setKeyError(null);
                    try {
                      const result = await activateSigningKey({
                        data: { tenantId: data.tenantId, realmId: summary.realm.id },
                      });
                      setKeyError(result.error);
                      if (!result.error) await router.invalidate();
                    } catch {
                      setKeyError("Unable to activate a signing key. Try again.");
                    } finally {
                      setKeyPending(false);
                    }
                  }}
                >
                  {keyPending ? "Activating…" : "Activate Signing Key"}
                </Button>
              )}
              {item.action && ["clients", "resources", "users"].includes(item.action) && (
                <a
                  className="mt-3 block text-sm text-accent-strong"
                  href={`${realmHref({ tenantId: data.tenantId, realmId: summary.realm.id })}/${item.action}`}
                >
                  Continue Setup
                </a>
              )}
              {item.code === "signing_key" && keyError && (
                <p role="alert" className="mt-3 text-destructive">
                  {keyError}
                </p>
              )}
            </div>
            <Badge variant="secondary">{item.state.replaceAll("_", " ")}</Badge>
          </div>
        ))}
      </section>
    </ConsoleShell>
  );
}
