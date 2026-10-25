import { createFileRoute } from "@tanstack/react-router";
import { getRole } from "@/server/role.functions";
import { RoleDetail } from "@/features/realm/roles";
export const Route = createFileRoute("/realm/$realmId/roles/$roleId")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getRole({ data: { realmId: params.realmId, roleId: params.roleId } });
      return data;
    },
  },
  component: () => <RoleDetail data={Route.useLoaderData()} />,
});
