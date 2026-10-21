import { createFileRoute } from "@tanstack/react-router";
import { getManagementGroup } from "@/server/management.functions";
import { ManagementGroupDetail } from "@/features/management/groups";
export const Route = createFileRoute("/tenants/$tenantId/groups/$groupId")({
  loader: ({ params }) =>
    getManagementGroup({ data: { tenantId: params.tenantId, groupId: params.groupId } }),
  component: Page,
});
function Page() {
  return <ManagementGroupDetail data={Route.useLoaderData()} />;
}
