import { createFileRoute } from "@tanstack/react-router";
import { getClient } from "@/server/client.functions";
import { ClientDetail } from "@/features/realm/client-detail";

export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/clients/$clientId")({
  loader: ({ params }) =>
    getClient({
      data: { tenantId: params.tenantId, realmId: params.realmId, clientId: params.clientId },
    }),
  component: Page,
});
function Page() {
  return <ClientDetail data={Route.useLoaderData()} />;
}
