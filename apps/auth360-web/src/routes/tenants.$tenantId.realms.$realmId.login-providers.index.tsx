import { createFileRoute } from "@tanstack/react-router";
import { getRealmProviders } from "@/server/providers.functions";
import { RealmProvidersPage } from "@/features/realm/providers";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/login-providers/")({
  validateSearch: (search: Record<string, unknown>) => ({
    error: search.error === "save_failed" ? "save_failed" : undefined,
  }),
  loader: ({ params }) => getRealmProviders({ data: params }),
  component: () => (
    <RealmProvidersPage data={Route.useLoaderData()} error={Route.useSearch().error} />
  ),
});
