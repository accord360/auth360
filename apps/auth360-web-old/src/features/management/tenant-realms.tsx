import { useRef } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { ConsoleShell } from "@/components/console-shell";
import { ResourceDirectory } from "@/components/resource-directory";
import { RealmForm } from "@/features/realm/realm-form";
import { Badge } from "@auth360/identity-core-ui/components/badge";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { createRealm } from "@/server/realm.functions";
import {
  getTenantDirectory,
  getRealmDirectory,
  getRealmCreateContext,
} from "@/server/tenant-directory.functions";
export function Tenants({ data }: { data: Awaited<ReturnType<typeof getTenantDirectory>> }) {
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={JSON.stringify(data.query)}
        title="Tenants"
        base="/tenants"
        query={data.query}
        items={data.directory.items.map((tenant) => ({ ...tenant, id: tenant.tenant_id }))}
        nextCursor={data.directory.next_cursor}
        canCreate={false}
        createLabel="Create Tenant"
        statusFilter={false}
        columns={[
          { label: "Membership", cell: (tenant) => tenant.membership_role },
          { label: "Slug", cell: (tenant) => tenant.slug },
        ]}
      />
    </ConsoleShell>
  );
}
export function Realms({ data }: { data: Awaited<ReturnType<typeof getRealmDirectory>> }) {
  const base = `/tenants/${data.tenant.tenant_id}/realms`;
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={`${base}:${JSON.stringify(data.query)}`}
        title="Realms"
        base={base}
        query={data.query}
        items={data.directory.items}
        nextCursor={data.directory.next_cursor}
        canCreate={data.permissions.includes("realm:write")}
        createLabel="Create Realm"
        columns={[
          {
            label: "Issuer",
            cell: (realm) => <CopyValue value={realm.issuer} label={`${realm.name} Issuer`} />,
          },
          { label: "Status", cell: (realm) => <Badge variant="secondary">{realm.status}</Badge> },
        ]}
      />
    </ConsoleShell>
  );
}
export function RealmCreate({ data }: { data: Awaited<ReturnType<typeof getRealmCreateContext>> }) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const id = useRef<string | undefined>(undefined);
  const base = `/tenants/${data.tenant.tenant_id}/realms`;
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">Create Realm</h1>
      <section className="max-w-2xl rounded-xl border bg-card p-6">
        <RealmForm
          key={data.tenant.tenant_id}
          cancelHref={base}
          onSubmit={async ({ name, slug }) => {
            const result = await createRealm({
              data: { tenantId: data.tenant.tenant_id, name, slug },
            });
            if (result.id) id.current = result.id;
            return { error: result.error ?? undefined };
          }}
          onSuccess={async () => {
            await queryClient.invalidateQueries({
              queryKey: ["realm-choices", data.tenant.tenant_id],
            });
            await router.invalidate();
            await router.navigate({ to: String(`${base}/${id.current}`) });
          }}
        />
      </section>
    </ConsoleShell>
  );
}
