import { createFileRoute, notFound } from "@tanstack/react-router";
import { getRole } from "@/server/role.functions";
import { RoleEditor } from "@/features/realm/roles";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/roles/$roleId_/edit")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getRole({
        data: { tenantId: params.tenantId, realmId: params.realmId, roleId: params.roleId },
      });
      if (!data.canManage) throw notFound();
      return data;
    },
  },
  component: () => <RoleEditor data={Route.useLoaderData()} />,
});
