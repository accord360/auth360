import { createFileRoute } from "@tanstack/react-router";
import { getGroup } from "@/server/group.functions";
import { GroupDetail } from "@/features/realm/groups";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/groups/$groupId")({
  loader: ({ params }) =>
    getGroup({
      data: { tenantId: params.tenantId, realmId: params.realmId, groupId: params.groupId },
    }),
  component: Page,
});
function Page() {
  return <GroupDetail data={Route.useLoaderData()} />;
}
