import { createFileRoute } from "@tanstack/react-router";
import { getTenant } from "@/server/realm.functions";
import { getOperations } from "@/server/operations.functions";
import { AuditLogsPage } from "@/features/audit-logs";
export const Route = createFileRoute("/tenants/$tenantId/audit-logs")({
  loader: async ({ params }) => {
    const data = await getTenant({ data: params });
    return {
      ...data,
      operations: await getOperations({
        data: { ...params, includeHistory: true, query: { limit: 25 } },
      }),
    };
  },
  component: () => <AuditLogsPage data={Route.useLoaderData()} scope={Route.useParams()} />,
});
