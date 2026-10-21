import { createFileRoute, notFound } from "@tanstack/react-router";
import { getResource } from "@/server/resource.functions";
import { ResourceEditor } from "@/features/realm/resource-editor";
export const Route = createFileRoute(
  "/tenants/$tenantId/realms/$realmId/resources/$resourceId_/edit",
)({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getResource({
        data: { tenantId: params.tenantId, realmId: params.realmId, resourceId: params.resourceId },
      });
      if (!data.canManage) throw notFound();
      return data;
    },
  },
  component: Page,
});
function Page() {
  return <ResourceEditor data={Route.useLoaderData()} mode="edit" />;
}
