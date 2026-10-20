import type { ReactNode } from "react";
import { useState } from "react";
import { flushSync } from "react-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useLocation, useParams } from "@tanstack/react-router";
import { getConsole, selectTenant } from "@/server/console.functions";
import { getTenant } from "@/server/realm.functions";
import { Button } from "./ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "./ui/select";
import { ThemeControls } from "./theme-controls";
import { Field, FieldLabel, FieldError, FieldDescription } from "./ui/field";

export type ConsoleData = Awaited<ReturnType<typeof getConsole>>;

export function ConsoleShell({ data, children }: { data: ConsoleData; children: ReactNode }) {
  const queryClient = useQueryClient();
  const params = useParams({ strict: false });
  const pathname = useLocation({ select: (location) => location.pathname });
  const realmId = params.realmId ?? data.realmId;
  const realmBase = realmId
    ? data.mode === "management"
      ? `/tenants/${params.tenantId}/realms/${realmId}`
      : `/realm/${realmId}`
    : undefined;
  const [error, setError] = useState<string | null>(null);
  const [switching, setSwitching] = useState(false);
  return (
    <div className="min-h-screen">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b bg-card px-6 py-4">
        <a href="/console" className="flex items-center gap-3 font-bold">
          <img src="/lock.png" alt="" width="30" height="30" />
          Auth360
        </a>
        <div className="flex min-w-0 max-w-full flex-wrap items-center gap-4">
          {data.mode === "management" && data.tenants.length > 0 && (
            <Field className="w-auto" data-invalid={Boolean(error)}>
              <FieldLabel htmlFor="active-tenant" className="sr-only">
                Active Tenant
              </FieldLabel>
              <Select
                value={params.tenantId ?? data.selectedTenantId}
                disabled={switching}
                onValueChange={async (tenantId) => {
                  flushSync(() => {
                    setSwitching(true);
                    setError(null);
                  });
                  try {
                    await queryClient.cancelQueries();
                    await selectTenant({ data: { tenantId } });
                    queryClient.clear();
                    window.location.assign(`/tenants/${tenantId}`);
                  } catch {
                    setError("Unable to change Tenant. Try again.");
                    setSwitching(false);
                  }
                }}
              >
                <SelectTrigger
                  id="active-tenant"
                  aria-invalid={Boolean(error)}
                  aria-describedby={error ? "active-tenant-error" : undefined}
                  className="w-52"
                >
                  <SelectValue placeholder="Select a Tenant" />
                </SelectTrigger>
                <SelectContent>
                  {data.tenants.map((tenant) => (
                    <SelectItem key={tenant.tenant_id} value={tenant.tenant_id}>
                      {tenant.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <FieldError id="active-tenant-error">{error}</FieldError>
            </Field>
          )}
          {data.mode === "management" && params.tenantId && params.realmId && (
            <RealmSelector
              tenantId={params.tenantId}
              realmId={params.realmId}
              disabled={switching}
              onSelect={async (realmId) => {
                flushSync(() => {
                  setSwitching(true);
                  setError(null);
                });
                try {
                  await queryClient.cancelQueries();
                  queryClient.clear();
                  window.location.assign(`/tenants/${params.tenantId}/realms/${realmId}`);
                } catch {
                  setError("Unable to change Realm. Try again.");
                  setSwitching(false);
                }
              }}
            />
          )}
          <span className="min-w-0 max-w-full break-all text-sm text-muted-foreground">
            {data.identity.identifier ?? data.identity.displayName}
          </span>
          <ThemeControls />
          <Button variant="outline" asChild>
            <a href="/logout">Log Out</a>
          </Button>
        </div>
      </header>
      <div className="mx-auto flex max-w-7xl flex-col gap-6 px-6 py-8 md:flex-row">
        <nav aria-label="Console" className="flex flex-col gap-4 text-sm md:w-48 md:shrink-0">
          <a href="/console">Overview</a>
          {data.mode === "management" ? (
            <a href="/tenants">Tenants</a>
          ) : (
            <a href={`/realm/${data.realmId}`}>Realm</a>
          )}
          {data.mode === "management" && params.tenantId && (
            <section className="grid gap-3" aria-label="Management">
              <h2 className="font-semibold">Management</h2>
              {[
                ["Management Users", "users"],
                ["Management Groups", "groups"],
                ["Resource Sets", "resource-sets"],
              ].map(([label, path]) => (
                <a
                  key={path}
                  href={`/tenants/${params.tenantId}/${path}`}
                  aria-current={
                    pathname === `/tenants/${params.tenantId}/${path}` ? "page" : undefined
                  }
                >
                  {label}
                </a>
              ))}
            </section>
          )}
          {realmBase && (
            <section className="grid gap-3" aria-label="Realm">
              <h2 className="font-semibold">Realm</h2>
              <a href={realmBase}>Realm Overview</a>
              {[
                ["Resource Servers", "resources"],
                ["OAuth Clients", "clients"],
                ["Realm Users", "users"],
                ["Realm Groups", "groups"],
                ["Realm Roles", "roles"],
              ].map(([label, path]) => (
                <a
                  key={path}
                  href={`${realmBase}/${path}`}
                  aria-current={
                    pathname.replace(/\/$/, "") === `${realmBase}/${path}` ? "page" : undefined
                  }
                >
                  {label}
                </a>
              ))}
            </section>
          )}
        </nav>
        <main className="min-w-0 flex-1 space-y-6">
          {switching ? (
            <p role="status" aria-busy="true">
              Changing context…
            </p>
          ) : (
            children
          )}
        </main>
      </div>
    </div>
  );
}

function RealmSelector({
  tenantId,
  realmId,
  disabled,
  onSelect,
}: {
  tenantId: string;
  realmId: string;
  disabled: boolean;
  onSelect: (realmId: string) => Promise<void>;
}) {
  const choices = useQuery({
    queryKey: ["realm-choices", tenantId],
    queryFn: () => getTenant({ data: { tenantId } }),
    enabled: !disabled,
  });
  const realms = choices.data?.realms ?? [];
  return (
    <Field className="w-auto">
      <FieldLabel htmlFor="active-realm" className="sr-only">
        Active Realm
      </FieldLabel>
      <Select
        value={realmId}
        disabled={disabled || !choices.data?.canListRealms}
        onValueChange={(next) => {
          if (realms.some((realm) => realm.id === next)) void onSelect(next);
        }}
      >
        <SelectTrigger id="active-realm" className="w-52">
          <SelectValue placeholder="Choose a Realm" />
        </SelectTrigger>
        <SelectContent>
          {!realms.some((realm) => realm.id === realmId) && (
            <SelectItem value={realmId}>{realmId}</SelectItem>
          )}
          {realms.map((realm) => (
            <SelectItem key={realm.id} value={realm.id}>
              {realm.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {choices.isError && (
        <FieldDescription>
          Realm choices are temporarily unavailable. Use a direct link or reload.
        </FieldDescription>
      )}
    </Field>
  );
}
