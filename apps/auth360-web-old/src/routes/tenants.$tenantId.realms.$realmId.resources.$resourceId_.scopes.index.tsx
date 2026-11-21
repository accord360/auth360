import { createFileRoute } from "@tanstack/react-router";
import { getScopeDirectory } from "@/server/resource.functions";
import { Scopes } from "@/features/realm/scopes";
import { namedDirectorySearch } from "@/lib/directory-schema";
export const Route = createFileRoute(
  "/tenants/$tenantId/realms/$realmId/resources/$resourceId_/scopes/",
)({
  validateSearch: (search) => namedDirectorySearch.parse(search),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: async ({ params, deps }) => {
    const data = await getScopeDirectory({
      data: {
        tenantId: params.tenantId,
        realmId: params.realmId,
        resourceId: params.resourceId,
        query: deps.query,
      },
    });
    return data;
  },
  component: Page,
});
function Page() {
  return <Scopes data={Route.useLoaderData()} />;
}
