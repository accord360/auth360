import { msg } from "@auth360/ui-localization";
import { createFileRoute } from "@tanstack/react-router";
import { getCreationContext } from "../../server/platform.functions";
import { CreateDeployment } from "../../features/create-deployment";
export const Route = createFileRoute("/workspaces/$workspaceId_/new")({
  loader: ({ params }) => getCreationContext({ data: { workspace: params.workspaceId } }),
  component: () => {
    const { workspace, context, entitlements } = Route.useLoaderData();
    return ["owner", "admin", "developer"].includes(workspace.role) ? (
      <CreateDeployment
        key={workspace.id}
        workspace={workspace.id}
        workspaceName={workspace.name}
        context={context}
        entitlements={entitlements}
      />
    ) : (
      <main className="p-10">
        <h1>{msg("yourRoleCannotCreateServers")}</h1>
        <a href={`/workspaces/${workspace.id}`}>{msg("backToWorkspace")}</a>
      </main>
    );
  },
});
