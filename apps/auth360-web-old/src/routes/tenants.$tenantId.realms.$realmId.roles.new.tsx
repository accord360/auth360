import { createFileRoute, notFound } from "@tanstack/react-router";
import { getRoles } from "@/server/role.functions";
import { RoleEditor } from "@/features/realm/roles";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/roles/new")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getRoles({ data: { tenantId: params.tenantId, realmId: params.realmId } });
      if (!data.canManage) throw notFound();
      return data;
    },
  },
  component: () => <RoleEditor data={Route.useLoaderData()} />,
});
