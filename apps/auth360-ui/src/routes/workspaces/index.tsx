import { msg, enumLabel } from "@auth360/ui-localization";
import { SignOutDialog } from "../../features/sign-out-dialog";
import { createFileRoute, useLoaderData } from "@tanstack/react-router";

import { TeamCreate } from "../../features/team-create";

import { z } from "zod";
export const Route = createFileRoute("/workspaces/")({
  validateSearch: z.object({ after: z.string().uuid().optional() }),

  component: Workspaces,
});
function Workspaces() {
  const me = useLoaderData({ from: "__root__" }).me;
  if (!me) return null;
  return (
    <div className="py-4">
      <section className="mx-auto max-w-4xl space-y-8">
        <header>
          <p className="text-primary font-medium">AUTH360</p>
          <h1 className="text-4xl font-semibold mt-3">{msg("yourWorkspaces")}</h1>
          <p className="text-muted-foreground mt-4">
            {msg("yourPersonalWorkspaceWasCreatedAutomaticallyAndIs")}
          </p>
        </header>
        {me.unavailable ? (
          <p role="alert">{msg("yourWorkspaceIsTemporarilyUnavailablePleaseTryAgain")}</p>
        ) : me.signedIn ? (
          <section className="space-y-4">
            <h2 className="text-2xl font-semibold">{msg("yourWorkspaces")}</h2>
            <ul className="space-y-3">
              {me.workspaces.map((workspace) => (
                <li key={workspace.id} className="rounded-xl border bg-card p-5">
                  <h3 className="font-medium">
                    <a className="text-primary underline" href={`/workspaces/${workspace.id}`}>
                      {workspace.name}
                      {msg("openWorkspace")}
                    </a>
                  </h3>
                  <p className="text-sm text-muted-foreground mt-2">
                    {workspace.kind === "personal"
                      ? msg("personalWorkspace")
                      : msg("teamWorkspace")}{" "}
                    · {enumLabel(workspace.role)}
                  </p>
                </li>
              ))}
            </ul>
            {me.nextCursor && (
              <a className="text-primary underline" href={`/workspaces?after=${me.nextCursor}`}>
                {msg("nextWorkspaces")}
              </a>
            )}
            <SignOutDialog />
          </section>
        ) : (
          <a
            href="/auth/start"
            className="inline-flex rounded-lg bg-primary px-6 py-3 text-primary-foreground"
          >
            {msg("signInOrCreateAccount")}
          </a>
        )}
        {me.signedIn && <TeamCreate />}
        <div className="grid gap-6 md:grid-cols-2">
          <article className="rounded-xl border bg-card p-6">
            <h2 className="text-xl font-semibold">{msg("customerIdentity")}</h2>
            <p className="text-muted-foreground mt-3">
              {msg("separateServerForYourApplicationCustomerAccountsOrganizations")}
            </p>
            <p className="mt-6 text-sm">
              {msg("openWorkspaceToDiscoverCustomerIdentityAndReview")}
            </p>
          </article>
          <article className="rounded-xl border bg-card p-6">
            <h2 className="text-xl font-semibold">{msg("workforceIdentity")}</h2>
            <p className="text-muted-foreground mt-3">
              {msg("employeeIdentityAndAccessForYourOrganization")}
            </p>
            <p className="mt-6 text-sm">{msg("comingSoon")}</p>
          </article>
        </div>
        <p className="text-sm text-muted-foreground">
          {msg("yourPlatformWorkspaceIsSeparateFromCustomerAccounts")}
        </p>
      </section>
    </div>
  );
}
