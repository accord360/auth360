import { createFileRoute, notFound } from "@tanstack/react-router";
import { getManagementRole } from "@/server/management.functions";
import { ManagementRoleEditor } from "@/features/management/roles";
export const Route = createFileRoute("/tenants/$tenantId/roles/$roleId_/edit")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getManagementRole({
        data: { tenantId: params.tenantId, roleId: params.roleId },
      });
      if (!data.permissions.includes("role:write") || data.role.built_in) throw notFound();
      return data;
    },
  },
  component: () => <ManagementRoleEditor data={Route.useLoaderData()} />,
});
