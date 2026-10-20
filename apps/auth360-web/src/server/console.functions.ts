import { createServerFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { redirect } from "@tanstack/react-router";
import { readConfig } from "./config.server";
import { sessionHandle } from "./auth.server";
import { managementApi, unwrap } from "./api.server";
import { ApiFailure } from "./http.server";
import { z } from "zod";

export const getConsole = createServerFn({ method: "GET" }).handler(async () => {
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
    return {
      identity,
      tenants,
      mode: config.mode,
      realmId: config.realmId,
      selectedTenantId: session.selected_tenant?.tenant_id,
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
