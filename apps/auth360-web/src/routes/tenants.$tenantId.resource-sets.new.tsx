import { createFileRoute, notFound } from "@tanstack/react-router";
import { getTenant } from "@/server/realm.functions";
import { ResourceSetEditor } from "@/features/management/resource-sets";
export const Route = createFileRoute("/tenants/$tenantId/resource-sets/new")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getTenant({ data: { tenantId: params.tenantId } });
      if (!data.permissions.includes("resource:write")) throw notFound();
      return data;
    },
  },
  component: () => <ResourceSetEditor data={Route.useLoaderData()} />,
});
