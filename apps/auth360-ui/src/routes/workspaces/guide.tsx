import { createFileRoute, useLoaderData } from "@tanstack/react-router";
import { GettingStarted } from "../../features/getting-started";

export const Route = createFileRoute("/workspaces/guide")({
  component: Guide,
});
function Guide() {
  const me = useLoaderData({ from: "__root__" }).me;
  return (
    <div className="mx-auto max-w-5xl space-y-6 py-4">
      <h1 className="text-2xl font-semibold">Getting started</h1>
      {me?.signedIn ? <GettingStarted /> : <a href="/auth/start">Sign in to get started</a>}
      <section className="rounded-xl border p-5 text-sm">
        <h2 className="text-lg font-semibold">Platform access and product access</h2>
        <p className="mt-2 text-muted-foreground">
          Workspace roles control servers, membership and operational reports. Product
          administrators manage directories, applications and authentication policies inside each
          Customer Identity console. The same platform account is not automatically a product
          administrator.
        </p>
        <p className="mt-3 text-muted-foreground">
          Initial administrator passwords can be revealed once within 15 minutes of readiness. Save
          the credential securely. If it is unavailable, follow operator recovery instead of
          creating another server to recover existing data.
        </p>
      </section>
    </div>
  );
}
