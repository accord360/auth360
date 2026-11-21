import { createFileRoute } from "@tanstack/react-router";
import { getResourceDirectory } from "@/server/resource.functions";
import { directorySearch } from "@/lib/directory-schema";
import { Resources } from "@/features/realm/resources";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/resources/")({
  validateSearch: (search) => directorySearch.parse(search),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getResourceDirectory({
      data: { tenantId: params.tenantId, realmId: params.realmId, query: deps.query },
    }),
  component: Page,
});
function Page() {
  return <Resources data={Route.useLoaderData()} />;
}
