import { createFileRoute } from "@tanstack/react-router";
import { getScope } from "@/server/resource.functions";
import { ScopeDetail } from "@/features/realm/scopes";
export const Route = createFileRoute(
  "/tenants/$tenantId/realms/$realmId/resources/$resourceId_/scopes/$scopeId",
)({
  loader: async ({ params }) => {
    const data = await getScope({
      data: {
        tenantId: params.tenantId,
        realmId: params.realmId,
        resourceId: params.resourceId,
        scopeId: params.scopeId,
      },
    });
    return data;
  },
  component: Page,
});
function Page() {
  return <ScopeDetail data={Route.useLoaderData()} />;
}
