import { createServerFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { z } from "zod";
import { managementApi, standaloneApi, unwrap } from "./api.server";
import { readConfig } from "./config.server";
import { sessionHandle } from "./auth.server";
import { clientContext, clientError } from "./client-context.server";
import { ApiFailure } from "./http.server";

const id = z.string().regex(/^[a-z]+_[A-Za-z0-9_-]+$/);
const contextInput = z.object({ tenantId: id.optional(), realmId: id.optional() });
const page = z.object({
  cursor: z.string().max(4096).optional(),
  limit: z.number().int().min(1).max(100).optional(),
});
const query = page.extend({
  event_type: z.string().max(127).optional(),
  outcome: z.enum(["succeeded", "failed", "denied"]).optional(),
});
function account() {
  const config = readConfig();
  return managementApi(config, sessionHandle(getRequest()));
}
function unavailable(error: unknown) {
  return {
    state:
      error instanceof ApiFailure && [403, 404].includes(error.status)
        ? ("permission_required" as const)
        : ("unavailable" as const),
    message: clientError(error),
  };
}
export const getNotifications = createServerFn({ method: "GET" })
  .validator(page.optional())
  .handler(async ({ data }) =>
    unwrap(await account().GET("/account/notifications", { params: { query: data } })),
  );
export const markNotification = createServerFn({ method: "POST" })
  .validator(z.object({ id: id.optional() }))
  .handler(async ({ data }) => {
    try {
      const api = account();
      if (data.id)
        unwrap(
          await api.POST("/account/notifications/{notification_id}/read", {
            params: { path: { notification_id: data.id } },
          }),
        );
      else unwrap(await api.POST("/account/notifications/read-all"));
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const getOperations = createServerFn({ method: "GET" })
  .validator(
    contextInput.extend({ query: query.optional(), includeHistory: z.boolean().optional() }),
  )
  .handler(async ({ data }) => {
    const config = readConfig();
    const session = sessionHandle(getRequest());
    const api = managementApi(config, session);
    if (data.realmId) clientContext({ tenantId: data.tenantId, realmId: data.realmId });
    else if (config.mode !== "management" || !data.tenantId)
      throw new Error("This context is unavailable.");
    const path = { tenant_id: data.tenantId ?? "", realm_id: data.realmId ?? "" };
    const overview = async () => {
      try {
        const value = data.realmId
          ? config.mode === "management"
            ? unwrap(
                await api.GET("/tenants/{tenant_id}/realms/{realm_id}/overview", {
                  params: { path },
                }),
              )
            : unwrap(
                await standaloneApi(config, session).GET("/realm/{realm_id}/overview", {
                  params: { path },
                }),
              )
          : unwrap(await api.GET("/tenants/{tenant_id}/overview", { params: { path } }));
        return { state: "available" as const, value };
      } catch (error) {
        return unavailable(error);
      }
    };
    const activity = async () => {
      try {
        const params = { path, query: data.query };
        const value = data.realmId
          ? config.mode === "management"
            ? unwrap(
                await api.GET("/tenants/{tenant_id}/realms/{realm_id}/audit-events", { params }),
              )
            : unwrap(
                await standaloneApi(config, session).GET("/realm/{realm_id}/audit-events", {
                  params,
                }),
              )
          : unwrap(await api.GET("/tenants/{tenant_id}/audit-events", { params }));
        return { state: "available" as const, value };
      } catch (error) {
        return unavailable(error);
      }
    };
    const [summary, history] = await Promise.all([
      overview(),
      data.includeHistory ? activity() : Promise.resolve({ state: "not_requested" as const }),
    ]);
    return { summary, history };
  });
const sessionsInput = page.extend({
  scope: z.object({ tenantId: id.optional(), realmId: id, realmUserId: id }).optional(),
});
export const getSessions = createServerFn({ method: "GET" })
  .validator(sessionsInput)
  .handler(async ({ data }) => {
    try {
      let value;
      if (data.scope) {
        const { config, session, path } = clientContext(data.scope);
        const params = {
          path: { ...path, realm_user_id: data.scope.realmUserId },
          query: { cursor: data.cursor, limit: data.limit },
        };
        value =
          config.mode === "management"
            ? unwrap(
                await managementApi(config, session).GET(
                  "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/sessions",
                  { params },
                ),
              )
            : unwrap(
                await standaloneApi(config, session).GET(
                  "/realm/{realm_id}/users/{realm_user_id}/sessions",
                  { params },
                ),
              );
      } else
        value = unwrap(
          await account().GET("/account/sessions", {
            params: { query: { cursor: data.cursor, limit: data.limit } },
          }),
        );
      return { state: "available" as const, value };
    } catch (error) {
      return unavailable(error);
    }
  });
export const revokeSession = createServerFn({ method: "POST" })
  .validator(z.object({ scope: sessionsInput.shape.scope, sessionId: id.optional() }))
  .handler(async ({ data }) => {
    try {
      if (data.scope) {
        const { config, session, path } = clientContext(data.scope);
        const params = {
          path: {
            ...path,
            realm_user_id: data.scope.realmUserId,
            session_id: data.sessionId ?? "",
          },
        };
        if (config.mode === "management") {
          const api = managementApi(config, session);
          if (data.sessionId)
            unwrap(
              await api.POST(
                "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/sessions/{session_id}/revoke",
                { params },
              ),
            );
          else
            unwrap(
              await api.POST(
                "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/sessions/revoke-all",
                { params },
              ),
            );
        } else {
          const api = standaloneApi(config, session);
          if (data.sessionId)
            unwrap(
              await api.POST(
                "/realm/{realm_id}/users/{realm_user_id}/sessions/{session_id}/revoke",
                { params },
              ),
            );
          else
            unwrap(
              await api.POST("/realm/{realm_id}/users/{realm_user_id}/sessions/revoke-all", {
                params,
              }),
            );
        }
      } else {
        const api = account();
        if (data.sessionId)
          unwrap(
            await api.POST("/account/sessions/{session_id}/revoke", {
              params: { path: { session_id: data.sessionId } },
            }),
          );
        else unwrap(await api.POST("/account/sessions/revoke-all"));
      }
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
