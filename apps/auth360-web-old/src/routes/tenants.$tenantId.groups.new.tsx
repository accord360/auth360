import { createFileRoute } from "@tanstack/react-router";
import { getManagementCreateContext } from "@/server/management.functions";
import { ManagementGroupEditor } from "@/features/management/groups";
export const Route = createFileRoute("/tenants/$tenantId/groups/new")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getManagementCreateContext({
        data: { tenantId: params.tenantId, kind: "groups" },
      });

      return data;
    },
  },
  component: () => <ManagementGroupEditor data={Route.useLoaderData()} />,
});
