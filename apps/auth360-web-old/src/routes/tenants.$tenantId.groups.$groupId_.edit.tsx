import { createFileRoute, notFound } from "@tanstack/react-router";
import { getManagementGroup } from "@/server/management.functions";
import { ManagementGroupEditor } from "@/features/management/groups";
export const Route = createFileRoute("/tenants/$tenantId/groups/$groupId_/edit")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getManagementGroup({
        data: { tenantId: params.tenantId, groupId: params.groupId },
      });
      if (!data.permissions.includes("group:write")) throw notFound();
      return data;
    },
  },
  component: () => <ManagementGroupEditor data={Route.useLoaderData()} />,
});
