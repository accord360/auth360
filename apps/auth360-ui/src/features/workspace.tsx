import { msg, enumLabel } from "@auth360/ui-localization";
import { ViewerInstant } from "@auth360/ui-localization/instant";
import { EntitlementPanel } from "./entitlement-panel";
import type { Entitlements } from "../server/platform.functions";
import { GettingStarted } from "./getting-started";
import { pollDeploymentStatus } from "./deployment-polling";
import { AnimatedContent } from "./motion";

import { useEffect, useState, useRef } from "react";
import { useRouter } from "@tanstack/react-router";
import { Button } from "@auth360/identity-core-ui";
import { deploymentCommand, type Deployment } from "../server/platform.functions";

import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogCancel,
} from "@auth360/identity-core-ui/components/alert-dialog";
import type { Workspace } from "../server/platform.server";
export function WorkspacePage({
  workspace,
  items,
  nextCursor,
  entitlements,
}: {
  workspace: Workspace;
  items: Deployment[];
  nextCursor: string | null;
  entitlements: Entitlements | null;
}) {
  const router = useRouter();
  const trigger = useRef<HTMLElement | null>(null);
  const [confirmation, setConfirmation] = useState<{
    deployment: Deployment;
    command: "start" | "stop" | "retry" | "retire";
  } | null>(null);
  function show(value: NonNullable<typeof confirmation>) {
    trigger.current = document.activeElement as HTMLElement;
    setConfirmation(value);
  }
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const operate = ["owner", "admin", "developer"].includes(workspace.role);
  useEffect(() => {
    if (
      !items.some((item) =>
        ["requested", "provisioning", "starting", "stopping", "retiring"].includes(item.status),
      )
    )
      return;
    return pollDeploymentStatus(() => router.invalidate());
  }, [items, router, workspace.id]);
  async function confirm() {
    if (!confirmation) return;
    setPending(true);
    setError("");
    try {
      const result = await deploymentCommand({
        data: {
          workspace: workspace.id,
          id: confirmation.deployment.id,
          command: confirmation.command,
          expected_revision: confirmation.deployment.revision,
        },
      });
      if (!result.ok) setError(result.error);
      else setConfirmation(null);
      await router.invalidate();
    } catch {
      setError(msg("requestWasInterruptedRefreshToCheckItsCurrent"));
    } finally {
      setPending(false);
    }
  }
  return (
    <>
      <AnimatedContent className="mx-auto max-w-5xl py-4">
        <a className="text-primary" href="/workspaces">
          {msg("allWorkspacesBackLink")}
        </a>
        <header className="mt-8 flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-3xl font-semibold">{workspace.name}</h1>
            <p className="mt-2 text-muted-foreground">
              {enumLabel(workspace.role)}
              {msg("workspaceAccessIsSeparateFromProductAdministration")}
            </p>
          </div>
          {operate && entitlements?.can_create && (
            <a
              className="rounded-lg bg-primary px-5 py-3 text-primary-foreground"
              href={`/workspaces/${workspace.id}/new`}
            >
              {msg("createCustomerIdentityServer")}
            </a>
          )}
        </header>
        <div className="mt-6">
          <GettingStarted
            workspaceId={workspace.id}
            role={workspace.role}
            items={items}
            canCreate={entitlements?.can_create ?? false}
          />
        </div>
        <div className="mt-5">
          <EntitlementPanel summary={entitlements} />
        </div>
        <section className="mt-10 space-y-5">
          <h2 className="text-xl font-semibold">{msg("customerIdentityServers")}</h2>
          {items.length === 0 ? (
            <p className="rounded-xl border p-8 text-muted-foreground">
              {msg("noServersYetCustomerIdentityCreatesIndependentCustomer")}
            </p>
          ) : (
            items.map((item) => (
              <article
                id={`server-${item.id}`}
                tabIndex={-1}
                key={item.id}
                className="rounded-xl border bg-card p-6"
              >
                <div className="flex flex-wrap justify-between gap-4">
                  <h3 className="text-xl font-medium">{item.name}</h3>
                  {workspace.role !== "viewer" && (
                    <a
                      className="text-primary underline"
                      href={`/workspaces/${workspace.id}/deployments/${item.id}`}
                    >
                      {msg("viewConfiguration")}
                    </a>
                  )}
                  <span className="text-sm">{enumLabel(item.status)}</span>
                </div>
                <p className="mt-2 text-sm text-muted-foreground">
                  {msg("stage")}
                  {item.stage}
                  {msg("desiredState")}
                  {item.desired_state}
                </p>
                {item.observed_at && (
                  <p className="mt-1 text-xs text-muted-foreground">
                    {msg("lastChecked")}
                    {<ViewerInstant value={item.observed_at} />}
                  </p>
                )}
                <p className="mt-2 text-sm text-muted-foreground">
                  {item.backend === "kubernetes"
                    ? msg("managedCustomerIdentityServer")
                    : item.backend === "compose"
                      ? msg("localDeveloperServer")
                      : msg("deploymentEnvironmentUnavailable")}
                </p>
                {["requested", "provisioning", "starting"].includes(item.status) && (
                  <p className="mt-3 text-sm">{msg("setupIsInProgressRefreshServerStatusRetry")}</p>
                )}
                {item.status === "stopped" && (
                  <p className="mt-3 text-sm">
                    {msg("customerSignInIsStoppedDataConfigurationAnd")}
                  </p>
                )}
                {["stopping", "retiring"].includes(item.status) && (
                  <p className="mt-3 text-sm">
                    {msg("runtimeIsChangingStateDataAndAllowanceRemain")}
                  </p>
                )}
                {item.safe_error === "entitlement_policy_held" && (
                  <p role="status">{msg("executionIsHeldForSponsoringAccountPolicyReview")}</p>
                )}
                {item.status === "failed" && (
                  <p role="status" className="mt-3">
                    {msg("provisioningCouldNotCompleteExistingDataIsRetained")}
                  </p>
                )}
                {item.status === "ready" && (
                  <div className="mt-4 space-y-3">
                    <a
                      className="text-primary underline"
                      href={`${item.ui_origin}${item.ui_base_path}/admin/identity-directories`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {msg("openCustomerIdentityConsole")}
                    </a>
                    <p className="text-sm text-muted-foreground">
                      {msg("signInWithIndependentProductAdministratorFirstPassword")}
                    </p>
                    <p className="text-sm text-muted-foreground">
                      {msg("createDirectoryAndRegisterYourApplicationInProduct")}
                    </p>
                    {item.backend === "compose" && (
                      <p className="text-sm text-muted-foreground">
                        {msg("localDeveloperServerCheckLocalGatewayAndRuntime")}
                      </p>
                    )}
                    {operate && (
                      <form
                        method="post"
                        action={`/workspaces/${workspace.id}/deployments/${item.id}/handoff`}
                      >
                        <p className="mb-2 text-sm">
                          {msg("revealInitialPasswordOnceWithin15MinutesOf")}
                        </p>
                        <Button type="submit" variant="outline">
                          {msg("revealInitialAdministratorPassword")}
                        </Button>
                      </form>
                    )}
                  </div>
                )}
                <div className="mt-5 flex flex-wrap gap-3">
                  {operate && item.status === "ready" && (
                    <Button
                      variant="outline"
                      onClick={() => show({ deployment: item, command: "stop" })}
                    >
                      {msg("stop")}
                    </Button>
                  )}
                  {operate && item.status === "stopped" && (
                    <Button onClick={() => show({ deployment: item, command: "start" })}>
                      {msg("start")}
                    </Button>
                  )}
                  {operate && item.status === "failed" && (
                    <Button onClick={() => show({ deployment: item, command: "retry" })}>
                      {msg("retry")}
                    </Button>
                  )}
                  {workspace.role === "owner" &&
                    ["ready", "stopped", "failed"].includes(item.status) && (
                      <Button
                        variant="destructive"
                        onClick={() => show({ deployment: item, command: "retire" })}
                      >
                        {msg("retire")}
                      </Button>
                    )}
                </div>
                {item.status === "retired" && (
                  <p className="mt-4 text-sm">
                    {msg("runtimeRetiredDataAndAllowanceAreRetainedFor")}
                  </p>
                )}
              </article>
            ))
          )}
        </section>
        {nextCursor && (
          <a
            className="mt-4 block text-primary underline"
            href={`/workspaces/${workspace.id}?after=${nextCursor}`}
          >
            {msg("nextPageOfServers")}
          </a>
        )}
        <section className="mt-10 rounded-xl border p-6">
          <h2 className="text-xl font-semibold">{msg("workforceIdentity")}</h2>
          <p className="mt-2 text-muted-foreground">{msg("comingSoon")}</p>
        </section>
        <AlertDialog
          open={Boolean(confirmation)}
          onOpenChange={(open) => {
            if (!open && !pending) setConfirmation(null);
          }}
        >
          {confirmation && (
            <AlertDialogContent
              onCloseAutoFocus={(event) => {
                event.preventDefault();
                trigger.current?.focus();
              }}
            >
              <AlertDialogTitle>
                {confirmation.command[0].toUpperCase() + confirmation.command.slice(1)}{" "}
                {confirmation.deployment.name}?
              </AlertDialogTitle>
              <AlertDialogDescription>
                {confirmation.command === "retire"
                  ? msg("retiresRuntimeCustomerDataRetainedStorageAndSponsoring")
                  : confirmation.command === "stop"
                    ? msg("customerSignInAndProductConsoleWillBe")
                    : msg("workerWillResumeServerUsingItsExistingIdentity")}
              </AlertDialogDescription>
              <AlertDialogFooter>
                <AlertDialogCancel disabled={pending}>{msg("cancel")}</AlertDialogCancel>
                <Button disabled={pending} onClick={() => void confirm()}>
                  {pending ? msg("submitting") : msg("confirm")}
                </Button>
              </AlertDialogFooter>
            </AlertDialogContent>
          )}
        </AlertDialog>
        {error && (
          <p role="alert" className="mt-5 text-destructive">
            {error}
          </p>
        )}
      </AnimatedContent>
    </>
  );
}
