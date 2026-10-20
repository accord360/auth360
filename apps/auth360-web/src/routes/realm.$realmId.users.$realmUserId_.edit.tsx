import { createFileRoute, notFound } from "@tanstack/react-router";
import { getRealmUser } from "@/server/realm-user.functions";
import { RealmUserEditor } from "@/features/realm/users";
export const Route = createFileRoute("/realm/$realmId/users/$realmUserId_/edit")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getRealmUser({
        data: { realmId: params.realmId, userId: params.realmUserId },
      });
      if (!data.canManage) throw notFound();
      return data;
    },
  },
  component: () => <RealmUserEditor data={Route.useLoaderData()} />,
});
