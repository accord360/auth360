import { msg } from "@auth360/ui-localization";
import { createFileRoute } from "@tanstack/react-router";
import { getSettings } from "../../server/platform.functions";
import { Settings } from "../../features/settings";
import { z } from "zod";
export const Route = createFileRoute("/workspaces/$workspaceId_/settings")({
  validateSearch: z.object({ after: z.string().uuid().optional() }),
  loaderDeps: ({ search }) => ({ after: search.after }),
  loader: ({ params, deps }) => getSettings({ data: { workspace: params.workspaceId, ...deps } }),
  component: () => {
    const data = Route.useLoaderData();
    return (
      <>
        <Settings key={data.workspace.id} {...data} />
        {data.nextMemberCursor && (
          <a
            className="block p-6 text-primary underline"
            href={`/workspaces/${data.workspace.id}/settings?after=${data.nextMemberCursor}`}
          >
            {msg("nextMembers")}
          </a>
        )}
      </>
    );
  },
});
