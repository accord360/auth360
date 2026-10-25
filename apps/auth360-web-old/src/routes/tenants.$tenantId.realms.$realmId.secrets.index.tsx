import { createFileRoute } from "@tanstack/react-router";
import { getCustody } from "@/server/custody.functions";
import { CustodyPage } from "@/features/realm/custody/pages";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/secrets/")({
  validateSearch: (search: Record<string, unknown>) => ({
    cursor: typeof search.cursor === "string" ? search.cursor : undefined,
  }),
  loaderDeps: ({ search }) => ({ cursor: search.cursor }),
  loader: ({ params, deps }) =>
    getCustody({
      data: { tenantId: params.tenantId, realmId: params.realmId, cursor: deps.cursor },
    }),
  component: () => <CustodyPage key={Route.useParams().realmId} data={Route.useLoaderData()} />,
});
