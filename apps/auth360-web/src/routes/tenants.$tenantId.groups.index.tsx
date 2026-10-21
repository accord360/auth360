import { createFileRoute } from "@tanstack/react-router";
import { getManagementGroupDirectory } from "@/server/management.functions";
import { ManagementGroups } from "@/features/management/groups";
import { directorySearch } from "@/lib/directory-schema";
export const Route = createFileRoute("/tenants/$tenantId/groups/")({
  validateSearch: (search) => directorySearch.parse(search),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getManagementGroupDirectory({ data: { tenantId: params.tenantId, query: deps.query } }),
  component: Page,
});
function Page() {
  return <ManagementGroups data={Route.useLoaderData()} />;
}
