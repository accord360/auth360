import { createFileRoute } from "@tanstack/react-router";
import { getRealmUserDirectory } from "@/server/realm-user.functions";
import { directorySearch } from "@/lib/directory-schema";
import { RealmUsers } from "@/features/realm/users";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/users/")({
  validateSearch: (s) => directorySearch.parse(s),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getRealmUserDirectory({
      data: { tenantId: params.tenantId, realmId: params.realmId, query: deps.query },
    }),
  component: () => <RealmUsers data={Route.useLoaderData()} />,
});
