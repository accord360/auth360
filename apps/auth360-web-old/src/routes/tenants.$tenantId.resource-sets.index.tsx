import { createFileRoute } from "@tanstack/react-router";
import { getResourceSetDirectory } from "@/server/management.functions";
import { namedDirectorySearch } from "@/lib/directory-schema";
import { ResourceSets } from "@/features/management/resource-sets";
export const Route = createFileRoute("/tenants/$tenantId/resource-sets/")({
  validateSearch: (s) => namedDirectorySearch.parse(s),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getResourceSetDirectory({ data: { tenantId: params.tenantId, query: deps.query } }),
  component: () => <ResourceSets data={Route.useLoaderData()} />,
});
