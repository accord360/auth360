import { createFileRoute, notFound } from "@tanstack/react-router";
import { getPermissionContext } from "@/server/permission.functions";
import { PermissionCreate } from "@/features/realm/permissions";
export const Route = createFileRoute("/realm/$realmId/permissions/new")({
  loader: async ({ params }) => {
    const data = await getPermissionContext({ data: { realmId: params.realmId } });
    if (!data.canManage) throw notFound();
    return data;
  },
  component: Page,
});
function Page() {
  return <PermissionCreate data={Route.useLoaderData()} />;
}
