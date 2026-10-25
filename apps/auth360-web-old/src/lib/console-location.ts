export type ConsoleCrumb = { label: string; href?: string };

type LocationContext = {
  mode: "management" | "standalone";
  routeId: string;
  params: Record<string, string | undefined>;
  loaderData: unknown;
  tenants: Array<{ tenant_id: string; name: string }>;
};

function object(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : {};
}

function entityName(value: unknown, id: string | undefined, fallback: string): string {
  const item = object(value);
  if (!id || (item.id !== id && item.user_id !== id && item.code !== id)) return fallback;
  for (const key of ["name", "display_name", "code"]) {
    if (typeof item[key] === "string" && item[key]) return item[key];
  }
  return fallback;
}

/** Names come only from the current authorized loader, never decoded URL IDs. */
export function consoleLocation(context: LocationContext): ConsoleCrumb[] {
  const { mode, params, routeId, tenants } = context;
  const data = object(context.loaderData);
  const crumbs: ConsoleCrumb[] = [{ label: "Overview", href: "/console" }];
  const tenantId = mode === "management" ? params.tenantId : undefined;
  if (routeId === "/console") return [{ label: "Overview" }];
  if (mode === "management" && routeId.startsWith("/tenants")) {
    crumbs.push({ label: "Tenants", href: "/tenants" });
    if (tenantId) {
      const tenant = object(data.tenant);
      const name =
        tenant.tenant_id === tenantId && typeof tenant.name === "string"
          ? tenant.name
          : (tenants.find((item) => item.tenant_id === tenantId)?.name ?? "Tenant");
      crumbs.push({ label: name, href: `/tenants/${encodeURIComponent(tenantId)}` });
    }
  }
  let base = tenantId ? `/tenants/${encodeURIComponent(tenantId)}` : "";
  const realmId = params.realmId;
  if (realmId) {
    base = tenantId
      ? `${base}/realms/${encodeURIComponent(realmId)}`
      : `/realm/${encodeURIComponent(realmId)}`;
    const realm = object(object(data.summary).realm);
    crumbs.push({ label: entityName(realm, realmId, "Realm"), href: base });
  } else if (tenantId && routeId.includes("/realms")) {
    crumbs.push({ label: "Realms", href: `${base}/realms` });
  }
  const collections = [
    ["login-providers", "Sign-in providers", "provider", "providerId", "Provider"],
    ["clients", "OAuth Clients", "client", "clientId", "Client"],
    ["resources", "Resource Servers", "resource", "resourceId", "Resource Server"],
    [
      "users",
      realmId ? "Realm Users" : "Management Users",
      "user",
      realmId ? "realmUserId" : "userId",
      "User",
    ],
    ["groups", realmId ? "Realm Groups" : "Management Groups", "group", "groupId", "Group"],
    ["roles", realmId ? "Realm Roles" : "Management Roles", "role", "roleId", "Role"],
    ["secrets", "Keys and Credentials", "credential", "secretId", "Credential"],
    ["resource-sets", "Resource Sets", "set", "setId", "Resource Set"],
  ] as const;
  for (const [segment, label, key, param, singular] of collections) {
    if (!routeId.split("/").includes(segment)) continue;
    const href = `${base}/${segment}`;
    crumbs.push({ label, href });
    if (params[param]) {
      crumbs.push({
        label: entityName(data[key], params[param], singular),
        href: `${href}/${encodeURIComponent(params[param]!)}`,
      });
    }
    if (segment === "resources" && params.resourceId && routeId.split("/").includes("scopes")) {
      const scopesHref = `${href}/${encodeURIComponent(params.resourceId)}/scopes`;
      crumbs.push({ label: "Scopes", href: scopesHref });
      if (params.scopeId)
        crumbs.push({
          label: entityName(data.scope, params.scopeId, "Scope"),
          href: `${scopesHref}/${encodeURIComponent(params.scopeId)}`,
        });
    }
    break;
  }
  if (routeId.endsWith("/settings")) crumbs.push({ label: "Settings" });
  if (routeId.endsWith("/audit-logs")) crumbs.push({ label: "Audit logs" });
  if (routeId.endsWith("/new")) crumbs.push({ label: "Create" });
  if (routeId.endsWith("/edit")) crumbs.push({ label: "Edit" });
  if (routeId.endsWith("/invite")) crumbs.push({ label: "Invite" });
  const last = crumbs.at(-1);
  if (last) delete last.href;
  return crumbs;
}
