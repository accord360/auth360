import { createFileRoute } from "@tanstack/react-router";
import { getGroup } from "@/server/group.functions";
import { GroupDetail } from "@/features/realm/groups";
export const Route = createFileRoute("/realm/$realmId/groups/$groupId")({
  loader: ({ params }) => getGroup({ data: { realmId: params.realmId, groupId: params.groupId } }),
  component: Page,
});
function Page() {
  return <GroupDetail data={Route.useLoaderData()} />;
}
