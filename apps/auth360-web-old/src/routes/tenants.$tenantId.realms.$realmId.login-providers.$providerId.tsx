import { createFileRoute } from "@tanstack/react-router";
import { getRealmProviders } from "@/server/providers.functions";
import { RealmProvidersPage } from "@/features/realm/providers";
export const Route = createFileRoute(
  "/tenants/$tenantId/realms/$realmId/login-providers/$providerId",
)({
  validateSearch: (search: Record<string, unknown>) => ({
    error:
      search.error === "save_failed" || search.error === "storage_unavailable"
        ? search.error
        : undefined,
  }),
  loader: ({ params }) => getRealmProviders({ data: params }),
  component: () => (
    <RealmProvidersPage
      data={Route.useLoaderData()}
      providerId={Route.useParams().providerId}
      error={Route.useSearch().error}
    />
  ),
});
