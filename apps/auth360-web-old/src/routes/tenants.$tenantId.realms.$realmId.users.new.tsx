import { createFileRoute, notFound } from "@tanstack/react-router";
import { getRealmUserContext } from "@/server/realm-user.functions";
import { RealmUserEditor } from "@/features/realm/users";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/users/new")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getRealmUserContext({
        data: { tenantId: params.tenantId, realmId: params.realmId },
      });
      if (!data.canManage) throw notFound();
      return data;
    },
  },
  component: () => <RealmUserEditor data={Route.useLoaderData()} />,
});
