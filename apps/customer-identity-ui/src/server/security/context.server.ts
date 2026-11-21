import type { Config } from "../config/config.server";
import { ApiError, requireData } from "../api/client.server";
import { dispatch } from "../api/dispatch.generated";
import { session } from "./cookies.server";
import type { Operation } from "../../lib/operations";
export interface Authority {
  must_rotate_credential: boolean;
  deployment_owner: boolean;
  grants: { identity_directory_id: string; permissions: string[] }[];
}
export function permission(op: Operation): string | undefined {
  const path = op.path;
  if (!path.startsWith("/v1/admin/identity-directories/")) return;
  const suffix = path.split("identity_directory_id}")[1] ?? "";
  const kind = suffix.startsWith("/connectors")
    ? "connectors"
    : suffix.startsWith("/agents") || suffix.startsWith("/agent-options")
      ? "agents"
      : suffix.includes("/roles") || suffix.includes("/effective-authority")
        ? "roles"
        : suffix.startsWith("/users")
          ? "users"
          : suffix.startsWith("/groups")
            ? "groups"
            : suffix.startsWith("/resource-servers")
              ? "resources"
              : suffix.startsWith("/scope-catalog")
                ? "roles"
                : suffix.startsWith("/clients")
                  ? "clients"
                  : suffix.startsWith("/organizations")
                    ? "organizations"
                    : suffix.startsWith("/identity-providers")
                      ? "providers"
                      : suffix.startsWith("/signing-keys")
                        ? "keys"
                        : suffix.startsWith("/audit-events") || suffix.startsWith("/access-history")
                          ? "audit"
                          : "directory";
  return `${kind}.${op.method === "GET" ? "read" : "write"}`;
}
export function allowed(
  op: Operation,
  authority: Authority,
  params: Record<string, string>,
): boolean {
  if (authority.must_rotate_credential)
    return ["admin_password", "admin_logout", "administrator_view"].includes(op.id);
  if (authority.deployment_owner || op.path.startsWith("/v1/admin/me")) return true;
  if (op.id === "list") return true;
  if (
    ["administrator_grants", "administrator_set_grant", "administrator_remove_grant"].includes(
      op.id,
    )
  )
    return authority.grants.length > 0;
  const additional = ["agent_provision", "agent_create"].includes(op.id)
    ? ["clients.write", "connectors.read"]
    : op.id === "connector_create"
      ? ["resources.write"]
      : [];
  if (
    !additional.every((permission) =>
      authority.grants.some(
        (grant) =>
          grant.identity_directory_id === params.identity_directory_id &&
          grant.permissions.includes(permission),
      ),
    )
  )
    return false;
  const needed = permission(op);
  return (
    !!needed &&
    authority.grants.some(
      (g) =>
        g.identity_directory_id === params.identity_directory_id && g.permissions.includes(needed),
    )
  );
}
export async function context(
  request: Request,
  config: Config,
  op: Operation,
  params: Record<string, string>,
) {
  const admin = op.path.startsWith("/v1/admin/");
  const directory = admin ? undefined : params.identity_directory_id;
  const current = session(request, config, directory);
  if (!current) throw new ApiError(401);
  if (admin) {
    const authority = requireData(
      await dispatch(config, current.token, "administrator_view", {}),
    ) as Authority;
    if (!allowed(op, authority, params))
      throw new ApiError(403, authority.must_rotate_credential ? "rotation_required" : "forbidden");
    return { current, authority, directory };
  }
  requireData(
    await dispatch(config, current.token, "customer_session", {
      identity_directory_id: directory!,
    }),
  );
  return { current, authority: undefined, directory };
}
