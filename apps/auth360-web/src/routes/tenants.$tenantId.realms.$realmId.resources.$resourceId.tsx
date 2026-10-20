import { createFileRoute } from "@tanstack/react-router";
import { getResource } from "@/server/resource.functions";
import { ResourceDetail } from "@/features/realm/resources";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/resources/$resourceId")({
  loader: ({ params }) =>
    getResource({
      data: { tenantId: params.tenantId, realmId: params.realmId, resourceId: params.resourceId },
    }),
  component: Page,
});
function Page() {
  return <ResourceDetail data={Route.useLoaderData()} />;
}
