import { msg } from "@auth360/ui-localization";
import { ViewerInstant } from "@auth360/ui-localization/instant";
import { createFileRoute } from "@tanstack/react-router";
import { z } from "zod";
import { getReports } from "../../server/platform.functions";
export const Route = createFileRoute("/workspaces/$workspaceId_/reports")({
  validateSearch: z.object({ after: z.string().uuid().optional() }),
  loaderDeps: ({ search }) => search,
  loader: ({ params, deps }) => getReports({ data: { workspace: params.workspaceId, ...deps } }),
  component: () => {
    const data = Route.useLoaderData();
    return (
      <div className="mx-auto max-w-5xl py-4">
        <a href={`/workspaces/${data.workspace.id}`} className="text-primary">
          {msg("backToWorkspaceLink")}
        </a>
        <h1 className="mt-8 text-3xl font-semibold">{msg("activityAndOperationalReports")}</h1>
        <p className="mt-3 text-muted-foreground">
          {msg("workspaceAuditMetadataOnlyCustomerIdentitiesCredentialsAnd")}
        </p>
        <div className="mt-8 overflow-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr>
                <th className="p-3">{msg("action")}</th>
                <th className="p-3">{msg("time")}</th>
                <th className="p-3">{msg("resource")}</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((item) => (
                <tr key={item.id} className="border-t">
                  <td className="p-3">{item.action}</td>
                  <td className="p-3">{<ViewerInstant value={item.created_at} />}</td>
                  <td className="p-3 font-mono">{item.resource_id}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {data.nextCursor && (
          <a className="mt-5 inline-block text-primary" href={`?after=${data.nextCursor}`}>
            {msg("nextPage")}
          </a>
        )}
      </div>
    );
  },
});
