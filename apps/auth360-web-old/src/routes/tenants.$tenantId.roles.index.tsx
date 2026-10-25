import { createFileRoute } from "@tanstack/react-router";
import { getManagementRoleDirectory } from "@/server/management.functions";
import { namedDirectorySearch } from "@/lib/directory-schema";
import { ManagementRoles } from "@/features/management/roles";
export const Route = createFileRoute("/tenants/$tenantId/roles/")({
  validateSearch: (s) => namedDirectorySearch.parse(s),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getManagementRoleDirectory({ data: { tenantId: params.tenantId, query: deps.query } }),
  component: () => <ManagementRoles data={Route.useLoaderData()} />,
});
