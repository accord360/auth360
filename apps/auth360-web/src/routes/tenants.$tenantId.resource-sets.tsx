import { createFileRoute } from "@tanstack/react-router";
import { getResourceSets } from "@/server/management.functions";
import { ResourceSets } from "@/features/management/resource-sets";
export const Route = createFileRoute("/tenants/$tenantId/resource-sets")({
  loader: ({ params }) => getResourceSets({ data: { tenantId: params.tenantId } }),
  component: Page,
});
function Page() {
  return <ResourceSets data={Route.useLoaderData()} />;
}
