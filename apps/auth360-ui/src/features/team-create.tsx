import { msg } from "@auth360/ui-localization";
export function TeamCreate() {
  return (
    <section className="rounded-xl border bg-card p-6">
      <h2 className="text-xl font-semibold">{msg("additionalWorkspacesUnavailable")}</h2>
      <p className="mt-3 text-muted-foreground">
        {msg("yourPersonalWorkspaceIsCreatedAutomaticallyWhenYou")}
      </p>
    </section>
  );
}
