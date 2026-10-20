import { createFileRoute } from "@tanstack/react-router";
import { getClients } from "@/server/client.functions";
import { Clients } from "@/features/realm/clients";

export const Route = createFileRoute("/realm/$realmId/clients/")({
  loader: ({ params }) => getClients({ data: { realmId: params.realmId } }),
  component: Page,
});
function Page() {
  return <Clients data={Route.useLoaderData()} />;
}
