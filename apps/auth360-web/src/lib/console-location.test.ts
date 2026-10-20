import { describe, expect, it } from "vite-plus/test";
import { consoleLocation } from "./console-location";

const context = {
  mode: "management" as const,
  tenants: [{ tenant_id: "tnt_acme", name: "Acme" }],
  params: { tenantId: "tnt_acme", realmId: "rlm_production", clientId: "cli_portal" },
  loaderData: {
    summary: { realm: { id: "rlm_production", name: "Production" } },
    client: { id: "cli_portal", name: "Customer Portal" },
  },
  routeId: "/tenants/$tenantId/realms/$realmId/clients/$clientId",
};

describe("console location", () => {
  it("links authorized ancestors and leaves the current resource non-linked", () => {
    expect(consoleLocation(context)).toEqual([
      { label: "Overview", href: "/console" },
      { label: "Tenants", href: "/tenants" },
      { label: "Acme", href: "/tenants/tnt_acme" },
      { label: "Production", href: "/tenants/tnt_acme/realms/rlm_production" },
      { label: "OAuth Clients", href: "/tenants/tnt_acme/realms/rlm_production/clients" },
      { label: "Customer Portal" },
    ]);
  });

  it("keeps the resource as a linked ancestor on its editor", () => {
    const result = consoleLocation({ ...context, routeId: `${context.routeId}/edit` });
    expect(result.at(-2)).toEqual({
      label: "Customer Portal",
      href: "/tenants/tnt_acme/realms/rlm_production/clients/cli_portal",
    });
    expect(result.at(-1)).toEqual({ label: "Edit" });
  });

  it("omits Tenant concepts in standalone mode", () => {
    const result = consoleLocation({
      ...context,
      mode: "standalone",
      routeId: "/realm/$realmId/clients/$clientId",
    });
    expect(result.map((item) => item.label)).toEqual([
      "Overview",
      "Production",
      "OAuth Clients",
      "Customer Portal",
    ]);
    expect(result[1].href).toBe("/realm/rlm_production");
  });

  it("does not use stale or foreign loader names during context changes", () => {
    const result = consoleLocation({
      ...context,
      params: { tenantId: "tnt_other", realmId: "rlm_other", clientId: "cli_other" },
    });
    expect(result.map((item) => item.label)).toEqual([
      "Overview",
      "Tenants",
      "Tenant",
      "Realm",
      "OAuth Clients",
      "Client",
    ]);
    expect(JSON.stringify(result)).not.toMatch(/Acme|Production|Customer Portal/);
  });

  it("does not display raw resource IDs or decoded URL contents as names", () => {
    const result = consoleLocation({ ...context, loaderData: {} });
    expect(result.at(-1)).toEqual({ label: "Client" });
  });

  it("distinguishes management and Realm user directories", () => {
    const result = consoleLocation({
      ...context,
      routeId: "/tenants/$tenantId/users/$userId",
      params: { tenantId: "tnt_acme", userId: "usr_alice" },
      loaderData: { user: { user_id: "usr_alice", display_name: "Alice" } },
    });
    expect(result.slice(-2)).toEqual([
      { label: "Management Users", href: "/tenants/tnt_acme/users" },
      { label: "Alice" },
    ]);
  });

  it("labels creation without inventing a resource", () => {
    const result = consoleLocation({
      ...context,
      routeId: "/tenants/$tenantId/realms/$realmId/clients/new",
      params: { tenantId: "tnt_acme", realmId: "rlm_production" },
    });
    expect(result.slice(-2)).toEqual([
      { label: "OAuth Clients", href: "/tenants/tnt_acme/realms/rlm_production/clients" },
      { label: "Create" },
    ]);
  });
  it("keeps Resource Server and Scope ancestors on a Scope editor", () => {
    const result = consoleLocation({
      ...context,
      params: {
        tenantId: "tnt_acme",
        realmId: "rlm_production",
        resourceId: "res_api",
        scopeId: "scp_read",
      },
      routeId: "/tenants/$tenantId/realms/$realmId/resources/$resourceId_/scopes/$scopeId_/edit",
      loaderData: {
        ...context.loaderData,
        resource: { id: "res_api", name: "Orders API" },
        scope: { id: "scp_read", name: "Read Orders" },
      },
    });
    expect(result.slice(-4)).toEqual([
      { label: "Orders API", href: "/tenants/tnt_acme/realms/rlm_production/resources/res_api" },
      { label: "Scopes", href: "/tenants/tnt_acme/realms/rlm_production/resources/res_api/scopes" },
      {
        label: "Read Orders",
        href: "/tenants/tnt_acme/realms/rlm_production/resources/res_api/scopes/scp_read",
      },
      { label: "Edit" },
    ]);
  });
  it("labels encoded permission codes from authorized metadata", () => {
    const result = consoleLocation({
      ...context,
      params: { realmId: "rlm_production", permissionCode: "orders:read" },
      mode: "standalone",
      routeId: "/realm/$realmId/permissions/$permissionCode",
      loaderData: { ...context.loaderData, permission: { code: "orders:read" } },
    });
    expect(result.at(-1)).toEqual({ label: "orders:read" });
  });
  it("links the Realm directory on its dedicated creation page", () => {
    expect(
      consoleLocation({
        ...context,
        params: { tenantId: "tnt_acme" },
        routeId: "/tenants/$tenantId/realms/new",
      }).slice(-2),
    ).toEqual([{ label: "Realms", href: "/tenants/tnt_acme/realms" }, { label: "Create" }]);
  });
});
