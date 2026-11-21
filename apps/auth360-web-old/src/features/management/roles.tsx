import { useState } from "react";
import { Link, useRouter } from "@tanstack/react-router";
import { ConsoleShell } from "@/components/console-shell";
import { ResourceDirectory } from "@/components/resource-directory";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { Button } from "@auth360/identity-core-ui/components/button";
import { CustomRoleForm } from "./custom-role";
import {
  getManagementRoles,
  getManagementRoleDirectory,
  getManagementRole,
  deleteManagementRole,
} from "@/server/management.functions";
export function ManagementRoles({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementRoleDirectory>>;
}) {
  const base = `/tenants/${data.tenant.tenant_id}/roles`;
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={`${base}:${JSON.stringify(data.query)}`}
        title="Management Roles"
        base={base}
        query={data.query}
        items={data.directory.items}
        nextCursor={data.directory.next_cursor}
        canCreate={data.permissions.includes("role:write")}
        createLabel="Create Custom Management Role"
        statusFilter={false}
        columns={[
          { label: "Code", cell: (role) => role.code },
          { label: "Type", cell: (role) => (role.built_in ? "Built-in; read-only" : "Custom") },
          { label: "Version", cell: (role) => role.version },
        ]}
      />
    </ConsoleShell>
  );
}
export function ManagementRoleEditor({
  data,
}: {
  data:
    | Awaited<ReturnType<typeof getManagementRoles>>
    | Awaited<ReturnType<typeof getManagementRole>>;
}) {
  const role = "role" in data ? data.role : undefined;
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">
        {role ? `Edit ${role.name}` : "Create Custom Management Role"}
      </h1>
      <section className="max-w-2xl rounded-xl border bg-card p-6">
        <CustomRoleForm
          key={`${data.tenant.tenant_id}:${role?.id ?? "new"}`}
          tenantId={data.tenant.tenant_id}
          catalog={data.catalog}
          role={role}
        />
      </section>
    </ConsoleShell>
  );
}
export function ManagementRoleDetail({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementRole>>;
}) {
  return (
    <ManagementRoleDetailContent key={`${data.tenant.tenant_id}:${data.role.id}`} data={data} />
  );
}
function ManagementRoleDetailContent({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementRole>>;
}) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const role = data.role;
  const base = `/tenants/${data.tenant.tenant_id}/roles`;
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">{role.name}</h1>
      <CopyValue value={role.id} label="Management Role ID" />
      <p>
        {role.code} · Version {role.version} · {role.built_in ? "Built-in; read-only" : "Custom"}
      </p>
      <ul>
        {role.permissions.map((code) => (
          <li key={code}>
            {data.catalog.find((p) => p.code === code)?.title ?? code} · {code}
          </li>
        ))}
      </ul>
      {!role.built_in && data.permissions.includes("role:write") && (
        <div className="flex gap-3">
          <Button asChild variant="outline">
            <Link to={String(`${base}/${role.id}/edit`)}>Edit Management Role</Link>
          </Button>
          <Button
            variant="destructive"
            disabled={pending}
            onClick={async () => {
              if (
                !window.confirm(
                  `Delete ${role.name}? A role referenced by current or historical grants cannot be deleted.`,
                )
              )
                return;
              setPending(true);
              try {
                const result = await deleteManagementRole({
                  data: { tenantId: data.tenant.tenant_id, roleId: role.id },
                });
                setMessage(result.error);
                if (!result.error) {
                  await router.navigate({ to: base });
                  await router.invalidate();
                }
              } catch {
                setMessage("Unable to delete this role. Try again.");
              } finally {
                setPending(false);
              }
            }}
          >
            Delete {role.name} Management Role
          </Button>
        </div>
      )}
      {message && <p role="alert">{message}</p>}
    </ConsoleShell>
  );
}
