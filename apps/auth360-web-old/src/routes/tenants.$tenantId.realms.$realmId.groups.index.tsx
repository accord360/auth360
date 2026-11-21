import { createFileRoute } from "@tanstack/react-router";
import { getGroupDirectory } from "@/server/group.functions";
import { directorySearch } from "@/lib/directory-schema";
import { Groups } from "@/features/realm/groups";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/groups/")({
  validateSearch: (s) => directorySearch.parse(s),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getGroupDirectory({
      data: { tenantId: params.tenantId, realmId: params.realmId, query: deps.query },
    }),
  component: () => <Groups data={Route.useLoaderData()} />,
});
