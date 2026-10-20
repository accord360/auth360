import { createFileRoute } from "@tanstack/react-router";
import { getRealmUsers } from "@/server/realm-user.functions";
import { RealmUsers } from "@/features/realm/users";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/users/")({
  loader: ({ params }) =>
    getRealmUsers({ data: { tenantId: params.tenantId, realmId: params.realmId } }),
  component: Page,
});
function Page() {
  return <RealmUsers data={Route.useLoaderData()} />;
}
