import { createFileRoute } from "@tanstack/react-router";
import { getDeploymentConfiguration } from "../../server/platform.functions";
import { CopyValue } from "@auth360/identity-core-ui";
export const Route = createFileRoute("/workspaces/$workspaceId_/deployments/$deploymentId")({
  loader: ({ params }) =>
    getDeploymentConfiguration({
      data: { workspace: params.workspaceId, id: params.deploymentId },
    }),
  component: Details,
});
function Details() {
  const { workspace, configuration } = Route.useLoaderData();
  return (
    <div className="mx-auto max-w-3xl py-4">
      <a className="text-primary underline" href={`/workspaces/${workspace.id}`}>
        Back to {workspace.name}
      </a>
      <h1 className="mt-8 text-3xl font-semibold">Server configuration</h1>
      <p className="my-4 text-muted-foreground">Customer Identity · Local container deployment</p>
      <dl className="grid gap-4 rounded-xl border bg-card p-6">
        <dt>Deployment ID</dt>
        <dd>
          <CopyValue label="Deployment ID" value={configuration.id} />
        </dd>
        <dt>Requested template version</dt>
        <dd>{configuration.desired_version}</dd>
        <dt>Installed template version</dt>
        <dd>{configuration.installed_version ?? "Not installed yet"}</dd>
        <dt>Created</dt>
        <dd>{configuration.created_at}</dd>
        <dt>Last changed</dt>
        <dd>{configuration.updated_at}</dd>
      </dl>
      <p className="mt-6 text-sm text-muted-foreground">
        The trusted worker pins image IDs for this installation. Workspace roles and product
        administrator permissions are separate.
      </p>
    </div>
  );
}
