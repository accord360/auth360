import { createFileRoute } from "@tanstack/react-router";
import { getWorkspace } from "../../server/platform.functions";
import { CreateDeployment } from "../../features/create-deployment";
export const Route = createFileRoute("/workspaces/$workspaceId_/new")({
  loader: ({ params }) => getWorkspace({ data: { workspace: params.workspaceId } }),
  component: () => {
    const { workspace } = Route.useLoaderData();
    return ["owner", "admin", "developer"].includes(workspace.role) ? (
      <CreateDeployment key={workspace.id} workspace={workspace.id} />
    ) : (
      <main className="p-10">
        <h1>Your role cannot create servers</h1>
        <a href={`/workspaces/${workspace.id}`}>Back to workspace</a>
      </main>
    );
  },
});
