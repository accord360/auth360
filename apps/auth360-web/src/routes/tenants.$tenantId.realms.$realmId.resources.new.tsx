import { createFileRoute, notFound } from "@tanstack/react-router";
import { getResourceContext } from "@/server/resource.functions";
import { ResourceEditor } from "@/features/realm/resource-editor";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/resources/new")({
  loader: async ({ params }) => {
    const data = await getResourceContext({
      data: { tenantId: params.tenantId, realmId: params.realmId },
    });
    if (!data.canManage) throw notFound();
    return data;
  },
  component: Page,
});
function Page() {
  return <ResourceEditor data={Route.useLoaderData()} mode="create" />;
}
