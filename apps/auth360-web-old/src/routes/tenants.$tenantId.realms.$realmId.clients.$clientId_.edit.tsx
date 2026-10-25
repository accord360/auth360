import { createFileRoute, notFound } from "@tanstack/react-router";
import { getClient } from "@/server/client.functions";
import { ClientEditor } from "@/features/realm/client-editor";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/clients/$clientId_/edit")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getClient({
        data: { tenantId: params.tenantId, realmId: params.realmId, clientId: params.clientId },
      });
      if (!data.canManage) throw notFound();
      return data;
    },
  },
  component: Page,
});
function Page() {
  return <ClientEditor data={Route.useLoaderData()} mode="edit" />;
}
