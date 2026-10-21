import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { clientScope } from "@/lib/client-schema";
import { getRealm } from "./realm.functions";
import { clientContext } from "./client-context.server";
import { managementApi, unwrap } from "./api.server";
export const getRealmFeatureContext = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ feature: z.enum(["groups", "roles"]) }))
  .handler(async ({ data }) => {
    const realm = await getRealm({ data });
    const { config, session } = clientContext(data);
    const permissions = data.tenantId
      ? unwrap(
          await managementApi(config, session).GET("/tenants/{tenant_id}/permissions", {
            params: { path: { tenant_id: data.tenantId } },
          }),
        ).permissions
      : [];
    return {
      ...realm,
      canManage:
        !data.tenantId ||
        permissions.includes(data.feature === "groups" ? "group:write" : "role:write"),
    };
  });
