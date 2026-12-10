import { msg } from "@auth360/ui-localization";
import { ViewerInstant } from "@auth360/ui-localization/instant";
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
        {msg("inlineBackTo")}
        {workspace.name}
      </a>
      <h1 className="mt-8 text-3xl font-semibold">{msg("serverConfiguration")}</h1>
      <p className="my-4 text-muted-foreground">
        {msg("customerIdentityInlineTitle")}{" "}
        {configuration.backend === "kubernetes"
          ? msg("managedServer")
          : configuration.backend === "compose"
            ? msg("localDeveloperServer")
            : msg("environmentUnavailable")}
      </p>
      <dl className="grid gap-4 rounded-xl border bg-card p-6">
        <dt>{msg("deploymentId")}</dt>
        <dd>
          <CopyValue label={msg("deploymentId")} value={configuration.id} />
        </dd>
        <dt>{msg("requestedTemplateVersion")}</dt>
        <dd>{configuration.desired_version}</dd>
        <dt>{msg("installedTemplateVersion")}</dt>
        <dd>{configuration.installed_version ?? msg("notInstalledYet")}</dd>
        <dt>{msg("created")}</dt>
        <dd>{<ViewerInstant value={configuration.created_at} />}</dd>
        <dt>{msg("lastChanged")}</dt>
        <dd>{<ViewerInstant value={configuration.updated_at} />}</dd>
      </dl>
      <p className="mt-6 text-sm text-muted-foreground">{msg("workerImageAndAuthorityGuidance")}</p>
    </div>
  );
}
