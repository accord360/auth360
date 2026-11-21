import { createFileRoute } from "@tanstack/react-router";
import { getRealmUser } from "@/server/realm-user.functions";
import { RealmUserDetail } from "@/features/realm/users";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/users/$realmUserId")({
  loader: ({ params }) =>
    getRealmUser({
      data: { tenantId: params.tenantId, realmId: params.realmId, userId: params.realmUserId },
    }),
  component: Page,
});
function Page() {
  return <RealmUserDetail data={Route.useLoaderData()} />;
}
