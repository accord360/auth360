import { createFileRoute } from "@tanstack/react-router";
import { getRealmUserDirectory } from "@/server/realm-user.functions";
import { directorySearch } from "@/lib/directory-schema";
import { RealmUsers } from "@/features/realm/users";
export const Route = createFileRoute("/realm/$realmId/users/")({
  validateSearch: (s) => directorySearch.parse(s),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ params, deps }) =>
    getRealmUserDirectory({ data: { realmId: params.realmId, query: deps.query } }),
  component: () => <RealmUsers data={Route.useLoaderData()} />,
});
