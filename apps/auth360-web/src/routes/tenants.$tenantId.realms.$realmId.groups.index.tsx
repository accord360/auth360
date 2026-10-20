import { createFileRoute } from "@tanstack/react-router";
import { getGroups } from "@/server/group.functions";
import { Groups } from "@/features/realm/groups";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/groups/")({
  loader: ({ params }) =>
    getGroups({ data: { tenantId: params.tenantId, realmId: params.realmId } }),
  component: Page,
});
function Page() {
  return <Groups data={Route.useLoaderData()} />;
}
