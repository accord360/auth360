import { createFileRoute } from "@tanstack/react-router";
import { getTenantDirectory } from "@/server/tenant-directory.functions";
import { namedDirectorySearch } from "@/lib/directory-schema";
import { Tenants } from "@/features/management/tenant-realms";
export const Route = createFileRoute("/tenants/")({
  validateSearch: (search) => namedDirectorySearch.parse(search),
  loaderDeps: ({ search }) => ({ query: search }),
  loader: ({ deps }) => getTenantDirectory({ data: { query: deps.query } }),
  component: () => <Tenants data={Route.useLoaderData()} />,
});
