import { createFileRoute } from "@tanstack/react-router";
import { getManagementGroups } from "@/server/management.functions";
import { ManagementGroups } from "@/features/management/groups";
export const Route = createFileRoute("/tenants/$tenantId/groups/")({
  loader: ({ params }) => getManagementGroups({ data: { tenantId: params.tenantId } }),
  component: Page,
});
function Page() {
  return <ManagementGroups data={Route.useLoaderData()} />;
}
