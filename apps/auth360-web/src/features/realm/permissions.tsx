import { useRef } from "react";
import { Link, useRouter } from "@tanstack/react-router";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@/components/copy-value";
import { PairForm } from "@/components/pair-form";
import { ResourceDirectory } from "@/components/resource-directory";
import { permissionInput } from "@/lib/role-schema";
import { realmHref } from "@/lib/client-schema";
import {
  getPermissionContext,
  getPermissionDirectory,
  getPermission,
} from "@/server/permission.functions";
import { definePermission } from "@/server/role.functions";
export function Permissions({
  data,
}: {
  data: Awaited<ReturnType<typeof getPermissionDirectory>>;
}) {
  const base = `${realmHref({ tenantId: data.tenantId, realmId: data.summary.realm.id })}/permissions`;
  const items = data.directory.items.map((permission) => ({
    ...permission,
    id: permission.code,
    name: permission.code,
  }));
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={`${base}:${JSON.stringify(data.query)}`}
        title="Application Permissions"
        base={base}
        query={data.query}
        items={items}
        nextCursor={data.directory.next_cursor}
        canCreate={data.canManage}
        createLabel="Define Permission"
        statusFilter={false}
        searchLabel="Search by Code"
        columns={[{ label: "Description", cell: (permission) => permission.description ?? "—" }]}
      />
    </ConsoleShell>
  );
}
export function PermissionCreate({
  data,
}: {
  data: Awaited<ReturnType<typeof getPermissionContext>>;
}) {
  const router = useRouter();
  const context = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const base = `${realmHref(context)}/permissions`;
  const savedCode = useRef("");
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">Define Application Permission</h1>
      <section className="max-w-2xl rounded-xl border bg-card p-6">
        <PairForm
          key={data.summary.realm.id}
          nameLabel="Permission Code"
          valueLabel="Permission Description"
          nameSchema={permissionInput.shape.code}
          valueSchema={permissionInput.shape.description}
          submitLabel="Define Permission"
          cancelHref={base}
          onSubmit={async ({ name, value }) => {
            const result = await definePermission({
              data: { scope: context, input: { code: name, description: value } },
            });
            if (result.result) savedCode.current = result.result.code;
            return result;
          }}
          onSuccess={async () => {
            await router.invalidate();
            await router.navigate({
              to: String(`${base}/${encodeURIComponent(savedCode.current)}`),
            });
          }}
        />
      </section>
    </ConsoleShell>
  );
}
export function PermissionDetail({ data }: { data: Awaited<ReturnType<typeof getPermission>> }) {
  const base = realmHref({ tenantId: data.tenantId, realmId: data.summary.realm.id });
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">{data.permission.code}</h1>
      <CopyValue value={data.permission.code} label="Permission Code" />
      <p>{data.permission.description || "No description provided."}</p>
      <p>Used by {data.permission.role_count} application roles.</p>
      <Link className="underline" to={String(`${base}/roles`)}>
        View Realm Roles
      </Link>
    </ConsoleShell>
  );
}
