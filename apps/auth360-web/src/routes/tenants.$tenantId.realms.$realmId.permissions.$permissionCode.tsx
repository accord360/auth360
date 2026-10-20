import { createFileRoute } from "@tanstack/react-router";
import { getPermission } from "@/server/permission.functions";
import { PermissionDetail } from "@/features/realm/permissions";
export const Route = createFileRoute(
  "/tenants/$tenantId/realms/$realmId/permissions/$permissionCode",
)({
  loader: async ({ params }) => {
    const data = await getPermission({
      data: {
        tenantId: params.tenantId,
        realmId: params.realmId,
        permissionCode: params.permissionCode,
      },
    });
    return data;
  },
  component: Page,
});
function Page() {
  return <PermissionDetail data={Route.useLoaderData()} />;
}
