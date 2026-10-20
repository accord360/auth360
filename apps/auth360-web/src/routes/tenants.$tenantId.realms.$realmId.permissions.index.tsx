import { createFileRoute } from "@tanstack/react-router";
import { getPermissionDirectory } from "@/server/permission.functions";
import { Permissions } from "@/features/realm/permissions";
import { namedDirectorySearch } from "@/lib/directory-schema";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/permissions/")({
  validateSearch: (search) => namedDirectorySearch.parse(search),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: async ({ params, deps }) => {
    const data = await getPermissionDirectory({
      data: { tenantId: params.tenantId, realmId: params.realmId, query: deps.query },
    });
    return data;
  },
  component: Page,
});
function Page() {
  return <Permissions data={Route.useLoaderData()} />;
}
