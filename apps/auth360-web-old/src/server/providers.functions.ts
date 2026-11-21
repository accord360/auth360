import { createServerFn } from "@tanstack/react-start";
import { clientScope } from "@/lib/client-schema";
import { clientContext } from "./client-context.server";
import { managementApi, standaloneApi, unwrap } from "./api.server";
import { getRealm } from "./realm.functions";

export const getRealmProviders = createServerFn({ method: "GET" })
  .validator(clientScope)
  .handler(async ({ data }) => {
    const realm = await getRealm({ data });
    const { config, session, path } = clientContext(data);
    const params = { path };
    const providers =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/login-providers",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/login-providers", {
              params,
            }),
          );
    return {
      ...realm,
      providers,
      callback: `${config.publicOrigin}/auth/federation/realm/${data.realmId}/callback`,
    };
  });
