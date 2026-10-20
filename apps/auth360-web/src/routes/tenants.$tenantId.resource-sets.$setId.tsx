import { createFileRoute } from "@tanstack/react-router";
import { getResourceSet } from "@/server/management.functions";
import { ResourceSetDetail } from "@/features/management/resource-sets";
export const Route = createFileRoute("/tenants/$tenantId/resource-sets/$setId")({
  staleTime: 0,
  loader: {
    staleReloadMode: "blocking",
    handler: async ({ params }) => {
      const data = await getResourceSet({
        data: { tenantId: params.tenantId, setId: params.setId },
      });
      return data;
    },
  },
  component: () => <ResourceSetDetail data={Route.useLoaderData()} />,
});
