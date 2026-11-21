import { createFileRoute } from "@tanstack/react-router";
import { getManagementRole } from "@/server/management.functions";
import { ManagementRoleDetail } from "@/features/management/roles";
export const Route = createFileRoute("/tenants/$tenantId/roles/$roleId")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getManagementRole({
        data: { tenantId: params.tenantId, roleId: params.roleId },
      });
      return data;
    },
  },
  component: () => <ManagementRoleDetail data={Route.useLoaderData()} />,
});
