import type { Deployment } from "../server/platform.functions";
export function GettingStarted({
  workspaceId,
  role,
  items = [],
}: {
  workspaceId?: string;
  role?: string;
  items?: Deployment[];
}) {
  const canOperate = ["owner", "admin", "developer"].includes(role ?? "");
  const ready = items.find((item) => item.status === "ready");
  const pending = items.some((item) =>
    ["requested", "provisioning", "starting", "stopping", "retiring"].includes(item.status),
  );
  const failed = items.some((item) => item.status === "failed");
  const stopped = items.some((item) => item.status === "stopped");
  return (
    <section className="rounded-xl border bg-card p-5" aria-labelledby="getting-started-title">
      <h2 id="getting-started-title" className="text-lg font-semibold">
        Get started with Auth360
      </h2>
      <p className="mt-2 text-sm text-muted-foreground">
        Your workspace manages identity servers and your team’s access. Each server has its own
        administrator and customer accounts.
      </p>
      <ol className="mt-5 grid gap-4 text-sm sm:grid-cols-3">
        <li>
          <h3 className="font-medium">1. Choose your workspace</h3>
          <p className="mt-1 text-muted-foreground">
            Use a personal workspace, or create a team workspace to collaborate.
          </p>
        </li>
        <li>
          <h3 className="font-medium">2. Create an identity server</h3>
          <p className="mt-1 text-muted-foreground">
            Choose Customer Identity and wait for provisioning to finish. Workforce Identity is
            coming soon.
          </p>
        </li>
        <li>
          <h3 className="font-medium">3. Configure your product</h3>
          <p className="mt-1 text-muted-foreground">
            Save the initial administrator password, sign in to the product console, change the
            password, then create a directory and register your application.
          </p>
        </li>
      </ol>
      <div className="mt-5 border-t pt-4 text-sm">
        {!workspaceId ? (
          <a className="font-medium text-primary underline" href="/workspaces">
            Choose a workspace to begin
          </a>
        ) : (
          <>
            <p className="font-medium">Your next step</p>
            <p className="mt-1 text-muted-foreground">
              {!canOperate
                ? "Ask a workspace Owner, Admin or Developer to create or start a server and arrange product administrator access. Your platform role does not grant product access."
                : pending
                  ? "Provisioning or a lifecycle operation is in progress. Watch the server status below before continuing."
                  : ready
                    ? "Your server is running. Save its initial administrator handoff if still available, then continue setup in its product console. Ready does not mean a directory or application has been configured."
                    : failed
                      ? "Review the failed server’s message below, resolve its configuration issue, then use Retry."
                      : stopped
                        ? "Start an existing server below to continue with its retained configuration and data."
                        : "Create a Customer Identity server to start configuring authentication for your application."}
            </p>
            {canOperate && !pending && !ready && !failed && !stopped && (
              <a
                className="mt-3 inline-block font-medium text-primary underline"
                href={`/workspaces/${workspaceId}/new`}
              >
                Create Customer Identity server
              </a>
            )}
            {canOperate && ready && (
              <a
                className="mt-3 inline-block font-medium text-primary underline"
                href={`${ready.ui_origin}${ready.ui_base_path}/admin/identity-directories`}
              >
                Open Customer Identity console
              </a>
            )}
          </>
        )}
      </div>
    </section>
  );
}
