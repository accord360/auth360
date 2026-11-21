import { createFileRoute } from "@tanstack/react-router";
import { getRoleDirectory } from "@/server/role.functions";
import { namedDirectorySearch } from "@/lib/directory-schema";
import { Roles } from "@/features/realm/roles";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/roles/")({
  validateSearch: (s) => namedDirectorySearch.parse(s),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getRoleDirectory({
      data: { tenantId: params.tenantId, realmId: params.realmId, query: deps.query },
    }),
  component: () => <Roles data={Route.useLoaderData()} />,
});
