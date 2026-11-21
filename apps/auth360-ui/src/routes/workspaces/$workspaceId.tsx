import { createFileRoute } from "@tanstack/react-router";
import { getWorkspace } from "../../server/platform.functions";
import { WorkspacePage } from "../../features/workspace";
export const Route = createFileRoute("/workspaces/$workspaceId")({
  validateSearch: (search: Record<string, unknown>): { after?: string } => ({
    after: typeof search.after === "string" ? search.after : undefined,
  }),
  loaderDeps: ({ search }) => ({ after: search.after }),
  loader: ({ params, deps }) =>
    getWorkspace({ data: { workspace: params.workspaceId, after: deps.after } }),
  component: () => {
    const data = Route.useLoaderData();
    return <WorkspacePage key={data.workspace.id} {...data} />;
  },
});
