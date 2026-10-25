import { createFileRoute, notFound } from "@tanstack/react-router";
import { getScope } from "@/server/resource.functions";
import { ScopeEditor } from "@/features/realm/scopes";
export const Route = createFileRoute(
  "/realm/$realmId/resources/$resourceId_/scopes/$scopeId_/edit",
)({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getScope({
        data: { realmId: params.realmId, resourceId: params.resourceId, scopeId: params.scopeId },
      });
      if (!data.canManage) throw notFound();
      return data;
    },
  },
  component: Page,
});
function Page() {
  return <ScopeEditor data={Route.useLoaderData()} mode="edit" />;
}
