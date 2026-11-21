import { createFileRoute } from "@tanstack/react-router";
import { getManagementUserDirectory } from "@/server/management.functions";
import { ManagementUsers } from "@/features/management/users";
import { namedDirectorySearch } from "@/lib/directory-schema";
export const Route = createFileRoute("/tenants/$tenantId/users/")({
  validateSearch: (search) => namedDirectorySearch.parse(search),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getManagementUserDirectory({ data: { tenantId: params.tenantId, query: deps.query } }),
  component: Page,
});
function Page() {
  return <ManagementUsers data={Route.useLoaderData()} />;
}
