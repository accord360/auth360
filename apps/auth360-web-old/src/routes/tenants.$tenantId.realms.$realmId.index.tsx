import { createFileRoute } from "@tanstack/react-router";
import { getRealm } from "@/server/realm.functions";
import { RealmOverview } from "@/features/realm/overview";

export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/")({
  loader: ({ params }) =>
    getRealm({ data: { tenantId: params.tenantId, realmId: params.realmId } }),
  component: () => <RealmOverview data={Route.useLoaderData()} />,
});
