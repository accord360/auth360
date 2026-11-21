import { createFileRoute } from "@tanstack/react-router";
import { getRealmCreateContext } from "@/server/tenant-directory.functions";
import { RealmCreate } from "@/features/management/tenant-realms";
export const Route = createFileRoute("/tenants/$tenantId/realms/new")({
  loader: ({ params }) => getRealmCreateContext({ data: { tenantId: params.tenantId } }),
  component: () => <RealmCreate data={Route.useLoaderData()} />,
});
