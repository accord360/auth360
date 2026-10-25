import { OperationsPanel } from "@/components/operations-panel";
import { realmHref } from "@/lib/client-schema";
import { useState } from "react";
import { useRouter } from "@tanstack/react-router";
import { getRealm, activateSigningKey } from "@/server/realm.functions";
import { Button } from "@auth360/identity-core-ui/components/button";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { Badge } from "@auth360/identity-core-ui/components/badge";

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
      <div className="flex flex-wrap gap-3">
        <Button asChild variant="outline">
          <a href={`${realmHref({ tenantId: data.tenantId, realmId: summary.realm.id })}/settings`}>
            Realm settings
          </a>
        </Button>
        {data.canManageRealm && (
          <Button asChild variant="outline">
            <a
              href={`${realmHref({ tenantId: data.tenantId, realmId: summary.realm.id })}/login-providers`}
            >
              Sign-in providers
            </a>
          </Button>
        )}
        {data.canManageCustody && (
          <Button asChild variant="outline">
            <a
              href={`${realmHref({ tenantId: data.tenantId, realmId: summary.realm.id })}/secrets`}
            >
              Keys and Credentials
            </a>
          </Button>
        )}
      </div>
      <section
        className="space-y-6 rounded-xl border bg-card p-6 sm:p-8"
        aria-label="Realm setup guide"
      >
        <div className="space-y-2">
          <p className="text-sm font-medium text-primary">GET STARTED</p>
          <h2 className="text-2xl font-semibold tracking-tight">
            Connect your application to Auth360
          </h2>
          <p className="max-w-3xl text-muted-foreground">
            Follow these steps for user sign-in. The readiness checks below show your current
            configuration; finish by testing a real login.
          </p>
        </div>
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {[
            [
              "Choose sign-in methods",
              "Use email and password, or connect Google, Microsoft, or another provider. External sign-in is optional.",
              "login-providers",
              "Configure providers",
            ],
            [
              "Register your application",
              "Create an OAuth Client and set the exact URL where your app receives the sign-in callback.",
              "clients",
              "Configure application",
            ],
            [
              "Define API access",
              "Register your API audience and scopes, then allow the scopes your OAuth Client needs.",
              "resources",
              "Configure API scopes",
            ],
            [
              "Create your test user",
              "Create or activate a Realm user. Your management console account is separate from application users.",
              "users",
              "Manage Realm users",
            ],
            [
              "Grant access",
              "Grant the user access from the OAuth Client, then assign a Realm role with the requested API scopes.",
              "roles",
              "Configure Realm roles",
            ],
            [
              "Test the complete flow",
              "Open your OAuth Client and use Run This Flow. Complete login and consent, then verify a protected API call.",
              "clients",
              "Open client test flow",
            ],
          ].map(([title, description, destination, label], index) => (
            <article key={title} className="flex flex-col items-start gap-3 rounded-lg border p-5">
              <span className="flex size-8 items-center justify-center rounded-full bg-primary/10 text-sm font-semibold text-primary">
                {index + 1}
              </span>
              <h3 className="font-semibold">{title}</h3>
              <p className="flex-1 text-sm leading-relaxed text-muted-foreground">{description}</p>
              <Button asChild variant="outline" size="sm">
                <a
                  href={`${realmHref({ tenantId: data.tenantId, realmId: summary.realm.id })}/${destination}`}
                >
                  {label}
                </a>
              </Button>
            </article>
          ))}
        </div>
        <p className="text-sm text-muted-foreground">
          Building a service without user sign-in? Choose a Machine-to-Machine client; no Realm user
          or provider is required.
        </p>
      </section>
      <section id="setup-readiness" className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Setup readiness</h2>
        {summary.checklist.map((item) => (
          <div
            className="flex items-start justify-between gap-4 border-b pb-4 last:border-0"
            key={item.code}
          >
            <div>
              <h3 className="font-medium">
                {(
                  {
                    signing_key: "Activate token signing",
                    resource_scope: "Define your API and scopes",
                    client: "Register your application",
                    client_scope: "Allow application scopes",
                    client_callback: "Set the callback URL",
                    test_user: "Create a test Realm user",
                    interactive_ready: "Check interactive sign-in readiness",
                    machine_ready: "Check machine access readiness",
                  } as Record<string, string>
                )[item.code] ?? item.code.replaceAll("_", " ")}
              </h3>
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
      <OperationsPanel
        scope={{ tenantId: data.tenantId, realmId: summary.realm.id }}
        initial={data.operations}
      />
    </ConsoleShell>
  );
}
