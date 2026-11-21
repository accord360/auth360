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
          <h1 className="text-4xl font-semibold mt-3">Your workspaces</h1>
          <p className="text-muted-foreground mt-4">
            Choose a workspace or create a team to manage your identity servers.
          </p>
        </header>
        {me.unavailable ? (
          <p role="alert">Your workspace is temporarily unavailable. Please try again.</p>
        ) : me.signedIn ? (
          <section className="space-y-4">
            <h2 className="text-2xl font-semibold">Your workspaces</h2>
            <ul className="space-y-3">
              {me.workspaces.map((workspace) => (
                <li key={workspace.id} className="rounded-xl border bg-card p-5">
                  <h3 className="font-medium">
                    <a className="text-primary underline" href={`/workspaces/${workspace.id}`}>
                      {workspace.name}
                    </a>
                  </h3>
                  <p className="text-sm text-muted-foreground mt-2">
                    {workspace.kind === "personal" ? "Personal workspace" : "Team workspace"} ·{" "}
                    {workspace.role.replaceAll("_", " ")}
                  </p>
                </li>
              ))}
            </ul>
            {me.nextCursor && (
              <a className="text-primary underline" href={`/workspaces?after=${me.nextCursor}`}>
                Next workspaces
              </a>
            )}
            <SignOutDialog />
          </section>
        ) : (
          <a
            href="/auth/start"
            className="inline-flex rounded-lg bg-primary px-6 py-3 text-primary-foreground"
          >
            Sign in or create an account
          </a>
        )}
        {me.signedIn && <TeamCreate />}
        <div className="grid gap-6 md:grid-cols-2">
          <article className="rounded-xl border bg-card p-6">
            <h2 className="text-xl font-semibold">Customer Identity</h2>
            <p className="text-muted-foreground mt-3">
              Customer accounts, organizations and application authentication on your
              infrastructure.
            </p>
            <p className="mt-6 text-sm">Create a local server from a workspace.</p>
          </article>
          <article className="rounded-xl border bg-card p-6">
            <h2 className="text-xl font-semibold">Workforce Identity</h2>
            <p className="text-muted-foreground mt-3">
              Employee identity and access for your organization.
            </p>
            <p className="mt-6 text-sm">Coming soon</p>
          </article>
        </div>
        <p className="text-sm text-muted-foreground">
          Your platform workspace is separate from the customer accounts and administrators in each
          Customer Identity server.
        </p>
      </section>
    </div>
  );
}
