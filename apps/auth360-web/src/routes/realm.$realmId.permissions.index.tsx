import { createFileRoute } from "@tanstack/react-router";
import { getPermissionDirectory } from "@/server/permission.functions";
import { Permissions } from "@/features/realm/permissions";
import { namedDirectorySearch } from "@/lib/directory-schema";
export const Route = createFileRoute("/realm/$realmId/permissions/")({
  validateSearch: (search) => namedDirectorySearch.parse(search),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: async ({ params, deps }) => {
    const data = await getPermissionDirectory({
      data: { realmId: params.realmId, query: deps.query },
    });
    return data;
  },
  component: Page,
});
function Page() {
  return <Permissions data={Route.useLoaderData()} />;
}
