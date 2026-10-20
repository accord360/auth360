import { createFileRoute, notFound } from "@tanstack/react-router";
import { getGroup } from "@/server/group.functions";
import { GroupEditor } from "@/features/realm/groups";
export const Route = createFileRoute("/realm/$realmId/groups/$groupId_/edit")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getGroup({ data: { realmId: params.realmId, groupId: params.groupId } });
      if (!data.canManage) throw notFound();
      return data;
    },
  },
  component: () => <GroupEditor data={Route.useLoaderData()} />,
});
