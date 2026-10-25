import { createFileRoute, notFound } from "@tanstack/react-router";
import { getManagementRoles } from "@/server/management.functions";
import { ManagementRoleEditor } from "@/features/management/roles";
export const Route = createFileRoute("/tenants/$tenantId/roles/new")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getManagementRoles({ data: { tenantId: params.tenantId } });
      if (!data.permissions.includes("role:write")) throw notFound();
      return data;
    },
  },
  component: () => <ManagementRoleEditor data={Route.useLoaderData()} />,
});
