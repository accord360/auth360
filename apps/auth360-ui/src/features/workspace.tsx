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
}: {
  workspace: Workspace;
  items: Deployment[];
  nextCursor: string | null;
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
      setError("The request was interrupted. Refresh to check its current status.");
    } finally {
      setPending(false);
    }
  }
  return (
    <>
      <AnimatedContent className="mx-auto max-w-5xl py-4">
        <a className="text-primary" href="/workspaces">
          ← All workspaces
        </a>
        <header className="mt-8 flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-3xl font-semibold">{workspace.name}</h1>
            <p className="mt-2 text-muted-foreground">
              {workspace.role.replaceAll("_", " ")} · Workspace access is separate from product
              administration.
            </p>
          </div>
          {operate && (
            <a
              className="rounded-lg bg-primary px-5 py-3 text-primary-foreground"
              href={`/workspaces/${workspace.id}/new`}
            >
              Create Customer Identity server
            </a>
          )}
        </header>
        <div className="mt-6">
          <GettingStarted workspaceId={workspace.id} role={workspace.role} items={items} />
        </div>
        <section className="mt-10 space-y-5">
          <h2 className="text-xl font-semibold">Customer Identity servers</h2>
          {items.length === 0 ? (
            <p className="rounded-xl border p-8 text-muted-foreground">
              No servers yet. Create a server to manage customer identities and applications.
            </p>
          ) : (
            items.map((item) => (
              <article key={item.id} className="rounded-xl border bg-card p-6">
                <div className="flex flex-wrap justify-between gap-4">
                  <h3 className="text-xl font-medium">{item.name}</h3>
                  {workspace.role !== "viewer" && (
                    <a
                      className="text-primary underline"
                      href={`/workspaces/${workspace.id}/deployments/${item.id}`}
                    >
                      View configuration
                    </a>
                  )}
                  <span className="text-sm">{item.status.replaceAll("_", " ")}</span>
                </div>
                <p className="mt-2 text-sm text-muted-foreground">
                  Stage: {item.stage} · Desired state: {item.desired_state}
                </p>
                {item.observed_at && (
                  <p className="mt-1 text-xs text-muted-foreground">
                    Last checked: {item.observed_at}
                  </p>
                )}
                {item.status === "failed" && item.safe_error && (
                  <p role="status" className="mt-3">
                    Provisioning could not complete. Existing data is retained. Retry or review the
                    deployment worker.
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
                      Open Customer Identity console
                    </a>
                    <p className="text-sm text-muted-foreground">
                      Sign in with the independent product administrator. The first password must be
                      changed in that console.
                    </p>
                    <p className="text-sm text-muted-foreground">
                      If the console does not open, check that the local gateway and product server
                      are running. On Colima, a host conflict on the platform port can remain
                      invisible to container health checks.
                    </p>
                    {operate && (
                      <form
                        method="post"
                        action={`/workspaces/${workspace.id}/deployments/${item.id}/handoff`}
                      >
                        <p className="mb-2 text-sm">
                          Reveal the initial password once, within 15 minutes of readiness. If
                          already consumed or expired, use operator recovery.
                        </p>
                        <Button type="submit" variant="outline">
                          Reveal initial administrator password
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
                      Stop
                    </Button>
                  )}
                  {operate && item.status === "stopped" && (
                    <Button onClick={() => show({ deployment: item, command: "start" })}>
                      Start
                    </Button>
                  )}
                  {operate && item.status === "failed" && (
                    <Button onClick={() => show({ deployment: item, command: "retry" })}>
                      Retry
                    </Button>
                  )}
                  {workspace.role === "owner" &&
                    ["ready", "stopped", "failed"].includes(item.status) && (
                      <Button
                        variant="destructive"
                        onClick={() => show({ deployment: item, command: "retire" })}
                      >
                        Retire
                      </Button>
                    )}
                </div>
                {item.status === "retired" && (
                  <p className="mt-4 text-sm">
                    Runtime removed. Data is retained for operator recovery until a root full reset.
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
            Next page of servers
          </a>
        )}
        <section className="mt-10 rounded-xl border p-6">
          <h2 className="text-xl font-semibold">Workforce Identity</h2>
          <p className="mt-2 text-muted-foreground">Coming soon</p>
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
                  ? "This permanently retires the server and removes its containers. The database and retained storage remain until operator cleanup or root docker compose down -v."
                  : confirmation.command === "stop"
                    ? "Customer sign-in and the product console will be unavailable. Stored identities and configuration are preserved."
                    : "The worker will resume this server using its existing identity, endpoints and data."}
              </AlertDialogDescription>
              <AlertDialogFooter>
                <AlertDialogCancel disabled={pending}>Cancel</AlertDialogCancel>
                <Button disabled={pending} onClick={() => void confirm()}>
                  {pending ? "Submitting…" : "Confirm"}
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
