import { createFileRoute } from "@tanstack/react-router";
import { getRealmDirectory } from "@/server/tenant-directory.functions";
import { Realms } from "@/features/management/tenant-realms";
import { directorySearch } from "@/lib/directory-schema";
export const Route = createFileRoute("/tenants/$tenantId/realms/")({
  validateSearch: (search) => directorySearch.parse(search),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getRealmDirectory({ data: { tenantId: params.tenantId, query: deps.query } }),
  component: () => <Realms data={Route.useLoaderData()} />,
});
