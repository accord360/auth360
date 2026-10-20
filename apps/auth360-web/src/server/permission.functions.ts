import { createServerFn } from "@tanstack/react-start";
import { clientScope } from "@/lib/client-schema";
import { namedDirectorySearch } from "@/lib/directory-schema";
import { permissionCode } from "@/lib/role-schema";
import { clientContext } from "./client-context.server";
import { managementApi, standaloneApi, unwrap } from "./api.server";
import { getRealm } from "./realm.functions";
export const getPermissionContext = createServerFn({ method: "GET" })
  .validator(clientScope)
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
    return { ...realm, canManage: !data.tenantId || permissions.includes("role:write") };
  });
export const getPermissionDirectory = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ query: namedDirectorySearch }))
  .handler(async ({ data }) => {
    const context = await getPermissionContext({ data });
    const { config, session, path } = clientContext(data);
    const params = {
      path,
      query: { q: data.query.q, sort: data.query.sort, cursor: data.query.cursor },
    };
    const directory =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/permissions/directory",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/permissions/directory", {
              params,
            }),
          );
    return { ...context, directory, query: data.query };
  });
export const getPermission = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ permissionCode }))
  .handler(async ({ data }) => {
    const context = await getPermissionContext({ data });
    const { config, session, path } = clientContext(data);
    const params = { path: { ...path, permission_code: data.permissionCode } };
    const permission =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/permissions/{permission_code}",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET(
              "/realm/{realm_id}/permissions/{permission_code}",
              { params },
            ),
          );
    return { ...context, permission };
  });
