import { msg } from "@auth360/ui-localization";
import { createFileRoute, useLoaderData } from "@tanstack/react-router";
import { GettingStarted } from "../../features/getting-started";

export const Route = createFileRoute("/workspaces/guide")({
  component: Guide,
});
function Guide() {
  const me = useLoaderData({ from: "__root__" }).me;
  return (
    <div className="mx-auto max-w-5xl space-y-6 py-4">
      <h1 className="text-2xl font-semibold">{msg("gettingStarted")}</h1>
      {me?.signedIn ? <GettingStarted /> : <a href="/auth/start">{msg("signInToGetStarted")}</a>}
      <section className="rounded-xl border p-5 text-sm">
        <h2 className="text-lg font-semibold">{msg("platformAccessAndProductAccess")}</h2>
        <p className="mt-2 text-muted-foreground">
          {msg("workspaceRolesControlServersMembershipAndOperationalReports")}
        </p>
        <p className="mt-3 text-muted-foreground">
          {msg("reviewYourServerNameIndependentProductAdministratorAnd")}
        </p>
      </section>
    </div>
  );
}
