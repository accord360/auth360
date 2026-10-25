import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { ConsoleShell } from "@/components/console-shell";
import { ResourceSettings } from "./resource-settings";
import type { getResource, getResourceContext } from "@/server/resource.functions";
type EditorData =
  | Awaited<ReturnType<typeof getResourceContext>>
  | Awaited<ReturnType<typeof getResource>>;
export function ResourceEditor({ data, mode }: { data: EditorData; mode: "create" | "edit" }) {
  const resource = "resource" in data ? data.resource : undefined;
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">
        {mode === "create" ? "Create Resource Server" : `Edit ${resource?.name}`}
      </h1>
      {resource && <CopyValue value={resource.id} label="Resource ID" />}
      <section className="max-w-2xl rounded-xl border bg-card p-6">
        <ResourceSettings
          key={`${scope.realmId}:${resource?.id ?? "new"}`}
          scope={scope}
          resource={resource}
          mode={mode}
        />
      </section>
    </ConsoleShell>
  );
}
