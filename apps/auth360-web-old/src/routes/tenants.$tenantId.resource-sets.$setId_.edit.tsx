import { createFileRoute, notFound } from "@tanstack/react-router";
import { getResourceSet } from "@/server/management.functions";
import { ResourceSetEditor } from "@/features/management/resource-sets";
export const Route = createFileRoute("/tenants/$tenantId/resource-sets/$setId_/edit")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getResourceSet({
        data: { tenantId: params.tenantId, setId: params.setId },
      });
      if (!data.permissions.includes("resource:write") || data.set.built_in) throw notFound();
      return data;
    },
  },
  component: () => <ResourceSetEditor data={Route.useLoaderData()} />,
});
