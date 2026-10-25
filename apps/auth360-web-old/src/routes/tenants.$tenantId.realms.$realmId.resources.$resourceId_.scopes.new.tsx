import { createFileRoute, notFound } from "@tanstack/react-router";
import { getScopeContext } from "@/server/resource.functions";
import { ScopeEditor } from "@/features/realm/scopes";
export const Route = createFileRoute(
  "/tenants/$tenantId/realms/$realmId/resources/$resourceId_/scopes/new",
)({
  loader: async ({ params }) => {
    const data = await getScopeContext({
      data: { tenantId: params.tenantId, realmId: params.realmId, resourceId: params.resourceId },
    });
    if (!data.canManage) throw notFound();
    return data;
  },
  component: Page,
});
function Page() {
  return <ScopeEditor data={Route.useLoaderData()} mode="create" />;
}
