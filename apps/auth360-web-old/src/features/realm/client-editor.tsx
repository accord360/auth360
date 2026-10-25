import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { ConsoleShell } from "@/components/console-shell";
import { ClientForm } from "./client-form";
import type { getClient, getClientContext } from "@/server/client.functions";
type EditorData =
  | Awaited<ReturnType<typeof getClientContext>>
  | Awaited<ReturnType<typeof getClient>>;
export function ClientEditor({ data, mode }: { data: EditorData; mode: "create" | "edit" }) {
  const client = "client" in data ? data.client : undefined;
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">
        {mode === "create" ? "Create Client" : `Edit ${client?.name}`}
      </h1>
      {client && <CopyValue value={client.id} label="Client ID" />}
      <section className="max-w-2xl rounded-xl border bg-card p-6">
        <ClientForm
          key={`${scope.realmId}:${client?.id ?? "new"}`}
          scope={scope}
          client={client}
          mode={mode}
        />
      </section>
    </ConsoleShell>
  );
}
