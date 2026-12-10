import { msg } from "@auth360/ui-localization";
import type { components } from "@auth360/customer-identity-api-client";
import type { Page } from "@auth360/customer-identity-console/models";

type Agent = components["schemas"]["AgentView"];
type Bindings = components["schemas"]["AgentBindingsView"];
/** Read-only composition; every source API still enforces directory authority. */
export async function integrationRelationships(
  kind: string,
  id: string,
  canRead: boolean,
  read: (operation: string, params?: Record<string, string>) => Promise<unknown>,
): Promise<NonNullable<Page["integrations"]>> {
  if (!canRead) return { state: "forbidden", agents: [] };
  try {
    const catalog = (await read("agent_list")) as { items: Agent[]; next_cursor?: string | null };
    if (catalog.next_cursor || catalog.items.length > 100)
      throw new Error(msg("incompleteCatalog"));
    const agents = catalog.items.filter((agent) =>
      kind === "admin_client_read"
        ? agent.client_id === id
        : kind === "agent_read"
          ? agent.id === id
          : true,
    );
    const rows = await Promise.all(
      agents.map(async (agent) => {
        const bindings = (await read("agent_binding_list", { agent_id: agent.id })) as Bindings;
        if (bindings.next_cursor) throw new Error(msg("incompleteBindings"));
        return {
          id: agent.id,
          name: agent.name,
          clientId: agent.client_id,
          enabled: agent.enabled,
          services: bindings.items
            .filter((binding) => kind !== "connector_read" || binding.connector_id === id)
            .map((binding) => ({
              id: binding.connector_id,
              name: binding.name,
              scopes: binding.scopes,
              seconds: binding.authorization_duration_seconds,
              enabled: binding.enabled,
            })),
        };
      }),
    );
    return {
      state: "available",
      agents: rows.filter((row) => kind !== "connector_read" || row.services.length > 0),
    };
  } catch (error) {
    return {
      state:
        error && typeof error === "object" && "status" in error && error.status === 403
          ? "forbidden"
          : "unavailable",
      agents: [],
    };
  }
}
