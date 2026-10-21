import { createFileRoute } from "@tanstack/react-router";
import { getRealm } from "@/server/realm.functions";
import { RealmSettingsPage } from "@/features/realm/settings";
export const Route = createFileRoute("/realm/$realmId/settings")({
  loader: ({ params }) => getRealm({ data: params }),
  component: () => <RealmSettingsPage data={Route.useLoaderData()} />,
});
