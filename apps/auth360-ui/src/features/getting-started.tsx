import { msg } from "@auth360/ui-localization";
import type { Deployment } from "../server/platform.functions";
export function GettingStarted({
  workspaceId,
  role,
  items = [],
  canCreate = true,
}: {
  workspaceId?: string;
  role?: string;
  items?: Deployment[];
  canCreate?: boolean;
}) {
  const canOperate = ["owner", "admin", "developer"].includes(role ?? "");
  const ready = items.find((item) => item.status === "ready");
  const pending = items.some((item) =>
    ["requested", "provisioning", "starting", "stopping", "retiring"].includes(item.status),
  );
  const failed = items.some((item) => item.status === "failed");
  const retired = items.some((item) => item.status === "retired");
  const stopped = items.some((item) => item.status === "stopped");
  return (
    <section className="rounded-xl border bg-card p-5" aria-labelledby="getting-started-title">
      <h2 id="getting-started-title" className="text-lg font-semibold">
        {msg("getStartedWithAuth360")}
      </h2>
      <p className="mt-2 text-sm text-muted-foreground">
        {msg("yourWorkspaceManagesIdentityServersAndYourTeam")}
      </p>
      <ol className="mt-5 grid gap-4 text-sm sm:grid-cols-3">
        <li>
          <h3 className="font-medium">{msg("stepChooseYourWorkspace")}</h3>
          <p className="mt-1 text-muted-foreground">
            {msg("yourPersonalWorkspaceIsCreatedAutomaticallyAdditionalWorkspaces")}
          </p>
        </li>
        <li>
          <h3 className="font-medium">{msg("stepCreateIdentityServer")}</h3>
          <p className="mt-1 text-muted-foreground">
            {msg("chooseCustomerIdentityAndWaitForProvisioningTo")}
          </p>
        </li>
        <li>
          <h3 className="font-medium">{msg("stepConfigureYourProduct")}</h3>
          <p className="mt-1 text-muted-foreground">
            {msg("saveInitialAdministratorPasswordSignInToProduct")}
          </p>
        </li>
      </ol>
      <div className="mt-5 border-t pt-4 text-sm">
        {!workspaceId ? (
          <a className="font-medium text-primary underline" href="/workspaces">
            {msg("chooseWorkspaceToBegin")}
          </a>
        ) : (
          <>
            <p className="font-medium">{msg("yourNextStep")}</p>
            <p className="mt-1 text-muted-foreground">
              {!canOperate
                ? msg("askWorkspaceOwnerAdminOrDeveloperToCreateOr")
                : ready
                  ? msg("yourServerIsRunningSaveItsInitialAdministrator")
                  : pending
                    ? msg("provisioningOrLifecycleOperationIsInProgressWatch")
                    : failed
                      ? msg("reviewFailedServerMessageBelowResolveItsConfiguration")
                      : stopped
                        ? msg("startExistingServerBelowToContinueWithIts")
                        : retired
                          ? msg("retiredServersRetainDataAndAllowanceAskOperator")
                          : msg("reviewAllowanceBelowThenCreateCustomerIdentityServer")}
            </p>
            {canOperate && canCreate && !pending && !ready && !failed && !stopped && !retired && (
              <a
                className="mt-3 inline-block font-medium text-primary underline"
                href={`/workspaces/${workspaceId}/new`}
              >
                {msg("createCustomerIdentityServer")}
              </a>
            )}
            {canOperate && ready && (
              <a
                className="mt-3 inline-block font-medium text-primary underline"
                href={`${ready.ui_origin}${ready.ui_base_path}/admin/identity-directories`}
              >
                {msg("openCustomerIdentityConsole")}
              </a>
            )}
          </>
        )}
      </div>
    </section>
  );
}
