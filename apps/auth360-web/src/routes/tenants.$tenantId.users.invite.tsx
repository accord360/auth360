import { createFileRoute } from "@tanstack/react-router";
import { getManagementCreateContext } from "@/server/management.functions";
import { ManagementUserInvite } from "@/features/management/users";
export const Route = createFileRoute("/tenants/$tenantId/users/invite")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getManagementCreateContext({
        data: { tenantId: params.tenantId, kind: "users" },
      });

      return data;
    },
  },
  component: () => <ManagementUserInvite data={Route.useLoaderData()} />,
});
