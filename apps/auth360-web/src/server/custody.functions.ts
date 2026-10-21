import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { clientScope } from "@/lib/client-schema";
import { clientContext, clientError } from "./client-context.server";
import { managementApi, standaloneApi, unwrap } from "./api.server";
import { getRealm } from "./realm.functions";

export const getCustody = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ cursor: z.string().max(128).optional() }))
  .handler(async ({ data }) => {
    const realm = await getRealm({ data });
    const { config, session, path } = clientContext(data);
    const params = { path, query: { cursor: data.cursor, limit: 25 } };
    const metadata =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/custody",
              { params: { path } },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/custody", {
              params: { path },
            }),
          );
    const directory =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/secrets",
              { params },
            ),
          )
        : unwrap(await standaloneApi(config, session).GET("/realm/{realm_id}/secrets", { params }));
    return { realm, metadata, directory };
  });
const secretScope = clientScope.extend({ secretId: z.string().regex(/^sec_[A-Za-z0-9_-]+$/) });
export const getSecretMetadata = createServerFn({ method: "GET" })
  .validator(secretScope)
  .handler(async ({ data }) => {
    const realm = await getRealm({ data });
    const { config, session, path } = clientContext(data);
    const params = { path: { ...path, secret_id: data.secretId } };
    const item =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/secrets/{secret_id}",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/secrets/{secret_id}", {
              params,
            }),
          );
    return { realm, item };
  });
export const changeSecretLifecycle = createServerFn({ method: "POST" })
  .validator(
    secretScope.extend({
      revision: z.number().int().positive(),
      action: z.enum(["rewrap", "retire"]),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data);
      const args = {
        params: { path: { ...path, secret_id: data.secretId } },
        body: { expected_revision: data.revision },
      };
      if (config.mode === "management") {
        const api = managementApi(config, session);
        if (data.action === "rewrap")
          unwrap(
            await api.POST(
              "/tenants/{tenant_id}/realms/{realm_id}/secrets/{secret_id}/rewrap",
              args,
            ),
          );
        else
          unwrap(
            await api.POST(
              "/tenants/{tenant_id}/realms/{realm_id}/secrets/{secret_id}/retire",
              args,
            ),
          );
      } else {
        const api = standaloneApi(config, session);
        if (data.action === "rewrap")
          unwrap(await api.POST("/realm/{realm_id}/secrets/{secret_id}/rewrap", args));
        else unwrap(await api.POST("/realm/{realm_id}/secrets/{secret_id}/retire", args));
      }
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
