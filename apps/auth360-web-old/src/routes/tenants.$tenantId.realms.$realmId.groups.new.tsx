import { createFileRoute, notFound } from "@tanstack/react-router";
import { getRealmFeatureContext } from "@/server/realm-console.functions";
import { GroupEditor } from "@/features/realm/groups";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/groups/new")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getRealmFeatureContext({
        data: { tenantId: params.tenantId, realmId: params.realmId, feature: "groups" },
      });
      if (!data.canManage) throw notFound();
      return data;
    },
  },
  component: () => <GroupEditor data={Route.useLoaderData()} />,
});
