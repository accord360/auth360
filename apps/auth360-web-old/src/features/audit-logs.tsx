import { ConsoleShell, type ConsoleData } from "@/components/console-shell";
import { OperationsPanel } from "@/components/operations-panel";
import type { getOperations } from "@/server/operations.functions";
export function AuditLogsPage({
  data,
  scope,
}: {
  data: { console: ConsoleData; operations: Awaited<ReturnType<typeof getOperations>> };
  scope: { tenantId?: string; realmId?: string };
}) {
  return (
    <ConsoleShell data={data.console}>
      <header className="space-y-2">
        <h1 className="text-3xl font-semibold">
          {scope.realmId ? "Realm audit logs" : "Tenant audit logs"}
        </h1>
        <p className="text-muted-foreground">
          Review recorded actions, actors, outcomes, and timestamps in this{" "}
          {scope.realmId ? "Realm" : "Tenant"}. Events appear newest first, with up to 25 per page.
        </p>
      </header>
      <OperationsPanel
        key={`${scope.tenantId}:${scope.realmId}`}
        scope={scope}
        initial={data.operations}
        audit
      />
    </ConsoleShell>
  );
}
