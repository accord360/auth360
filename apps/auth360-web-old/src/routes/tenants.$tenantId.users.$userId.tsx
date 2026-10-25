import { createFileRoute } from "@tanstack/react-router";
import { getManagementUser } from "@/server/management.functions";
import { ManagementUserDetail } from "@/features/management/users";
export const Route = createFileRoute("/tenants/$tenantId/users/$userId")({
  loader: ({ params }) =>
    getManagementUser({ data: { tenantId: params.tenantId, userId: params.userId } }),
  component: Page,
});
function Page() {
  return <ManagementUserDetail data={Route.useLoaderData()} />;
}
