import { getNotifications, getOperations } from "./operations.functions";
import { createServerFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { redirect } from "@tanstack/react-router";
import { readConfig } from "./config.server";
import { sessionHandle } from "./auth.server";
import { managementApi, unwrap } from "./api.server";
import { preferredRealm } from "./console-context.server";
import { ApiFailure } from "./http.server";
import { z } from "zod";

const tenantInput = z.object({ tenantId: z.string().regex(/^tnt_[A-Za-z0-9_-]+$/) });
async function loadRealmChoices(api: ReturnType<typeof managementApi>, tenantId: string) {
  try {
    const realms = unwrap(
      await api.GET("/tenants/{tenant_id}/realms", { params: { path: { tenant_id: tenantId } } }),
    );
    return { tenantId, realms, canListRealms: true };
  } catch (error) {
    if (!(error instanceof ApiFailure && [403, 404].includes(error.status))) throw error;
    return { tenantId, realms: [], canListRealms: false };
  }
}
export const getConsoleRealmChoices = createServerFn({ method: "GET" })
  .validator(tenantInput)
  .handler(async ({ data }) => {
    const config = readConfig();
    if (config.mode !== "management") throw new Error("Tenant context is unavailable.");
    return loadRealmChoices(managementApi(config, sessionHandle(getRequest())), data.tenantId);
  });

export const getConsole = createServerFn({ method: "GET" })
  .validator(tenantInput.optional())
  .handler(async ({ data }) => {
    const config = readConfig();
    try {
      const handle = sessionHandle(getRequest());
      const api = managementApi(config, handle);
      const session = unwrap(
        await api.POST("/session/resolve", { body: { session_handle: handle } }),
      );
      const identity = {
        userId: session.user_id,
        displayName: session.display_name,
        identifier: session.identifier,
      };
      const tenants = config.mode === "management" ? unwrap(await api.GET("/tenants")) : [];
      const requestedTenant =
        data?.tenantId ?? session.selected_tenant?.tenant_id ?? tenants[0]?.tenant_id;
      const selectedTenantId = tenants.find(
        (tenant) => tenant.tenant_id === requestedTenant,
      )?.tenant_id;
      const realmChoices =
        config.mode === "management" && selectedTenantId
          ? await loadRealmChoices(api, selectedTenantId)
          : undefined;
      let activeRealm: { id: string; name: string } | undefined;
      if (selectedTenantId) {
        const saved = preferredRealm(identity.userId, selectedTenantId);
        activeRealm = realmChoices?.realms.find((realm) => realm.id === saved);
        if (saved && !activeRealm) {
          try {
            const summary = unwrap(
              await api.GET("/tenants/{tenant_id}/realms/{realm_id}/onboarding", {
                params: { path: { tenant_id: selectedTenantId, realm_id: saved } },
              }),
            );
            activeRealm = { id: summary.realm.id, name: summary.realm.name };
          } catch (error) {
            if (!(error instanceof ApiFailure && [403, 404].includes(error.status))) throw error;
          }
        }
      }
      const notifications = await getNotifications().catch(() => null);
      const operationsScope =
        config.mode === "standalone"
          ? { realmId: config.realmId }
          : selectedTenantId
            ? { tenantId: selectedTenantId }
            : undefined;
      const operations = operationsScope ? await getOperations({ data: operationsScope }) : null;
      return {
        operations,
        operationsScope,
        notifications,
        identity,
        tenants,
        mode: config.mode,
        realmId: config.realmId,
        selectedTenantId,
        realmChoices,
        activeRealm,
      };
    } catch (error) {
      if (error instanceof ApiFailure && error.status === 401)
        throw redirect({ href: "/auth/start?return_to=%2Fconsole" });
      throw new Error("Unable to load the console. Try again.");
    }
  });

export const selectTenant = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId: z.string().regex(/^tnt_[A-Za-z0-9_-]+$/) }))
  .handler(async ({ data }) => {
    const config = readConfig();
    if (config.mode !== "management") throw new Error("Tenant selection is unavailable.");
    const api = managementApi(config, sessionHandle(getRequest()));
    unwrap(
      await api.POST("/tenants/{tenant_id}/select", {
        params: { path: { tenant_id: data.tenantId } },
      }),
    );
    return { selected: true };
  });
