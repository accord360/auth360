import { ConsoleShell } from "@/components/console-shell";
import { ResourceDirectory } from "@/components/resource-directory";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { Badge } from "@auth360/identity-core-ui/components/badge";
import { getClientDirectory } from "@/server/client.functions";
import { realmHref, applicationType, applicationTypes } from "@/lib/client-schema";
export function Clients({ data }: { data: Awaited<ReturnType<typeof getClientDirectory>> }) {
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={JSON.stringify(data.query)}
        title="OAuth Clients"
        base={`${realmHref(scope)}/clients`}
        query={data.query}
        items={data.directory.items}
        nextCursor={data.directory.next_cursor}
        canCreate={data.canManage}
        createLabel="Create Client"
        columns={[
          {
            label: "Application Type",
            cell: (client) => applicationTypes[applicationType.parse(client.application_type)],
          },
          {
            label: "Client ID",
            cell: (client) => <CopyValue value={client.id} label={`${client.name} Client ID`} />,
          },
          {
            label: "Callbacks",
            cell: (client) =>
              data.summary.clients.find((c) => c.id === client.id)?.callback_count ?? "—",
          },
          {
            label: "Allowed scopes",
            cell: (client) =>
              data.summary.clients.find((c) => c.id === client.id)?.allowed_scope_count ?? "—",
          },
          { label: "Status", cell: (client) => <Badge variant="secondary">{client.status}</Badge> },
        ]}
      />
    </ConsoleShell>
  );
}
