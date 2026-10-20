import { createFileRoute } from "@tanstack/react-router";
import { getResources } from "@/server/resource.functions";
import { Resources } from "@/features/realm/resources";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/resources/")({
  loader: ({ params }) =>
    getResources({ data: { tenantId: params.tenantId, realmId: params.realmId } }),
  component: Page,
});
function Page() {
  return <Resources data={Route.useLoaderData()} />;
}
