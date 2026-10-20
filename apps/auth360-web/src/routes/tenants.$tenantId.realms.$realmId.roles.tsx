import { createFileRoute } from "@tanstack/react-router";
import { getRoles } from "@/server/role.functions";
import { Roles } from "@/features/realm/roles";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/roles")({
  loader: ({ params }) =>
    getRoles({ data: { tenantId: params.tenantId, realmId: params.realmId } }),
  component: Page,
});
function Page() {
  return <Roles data={Route.useLoaderData()} />;
}
