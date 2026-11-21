import { createFileRoute } from "@tanstack/react-router";
import { getClientDirectory } from "@/server/client.functions";
import { directorySearch } from "@/lib/directory-schema";
import { Clients } from "@/features/realm/clients";

export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/clients/")({
  validateSearch: (search) => directorySearch.parse(search),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getClientDirectory({
      data: { tenantId: params.tenantId, realmId: params.realmId, query: deps.query },
    }),
  component: Page,
});
function Page() {
  return <Clients data={Route.useLoaderData()} />;
}
