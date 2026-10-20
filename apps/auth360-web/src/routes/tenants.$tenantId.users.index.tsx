import { createFileRoute } from "@tanstack/react-router";
import { getManagementUsers } from "@/server/management.functions";
import { ManagementUsers } from "@/features/management/users";
export const Route = createFileRoute("/tenants/$tenantId/users/")({
  loader: ({ params }) => getManagementUsers({ data: { tenantId: params.tenantId } }),
  component: Page,
});
function Page() {
  return <ManagementUsers data={Route.useLoaderData()} />;
}
