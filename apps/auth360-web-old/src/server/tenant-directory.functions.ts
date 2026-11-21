import { createServerFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { notFound, redirect } from "@tanstack/react-router";
import { z } from "zod";
import { directorySearch, namedDirectorySearch } from "@/lib/directory-schema";
import { getConsole } from "./console.functions";
import { getTenant } from "./realm.functions";
import { readConfig } from "./config.server";
import { sessionHandle } from "./auth.server";
import { managementApi, unwrap } from "./api.server";
const tenantInput = z.object({ tenantId: z.string().regex(/^tnt_[A-Za-z0-9_-]+$/) });
export const getTenantDirectory = createServerFn({ method: "GET" })
  .validator(z.object({ query: namedDirectorySearch }))
  .handler(async ({ data }) => {
    const console = await getConsole();
    if (console.mode === "standalone") throw redirect({ href: `/realm/${console.realmId}` });
    const directory = unwrap(
      await managementApi(readConfig(), sessionHandle(getRequest())).GET("/tenants/directory", {
        params: { query: { q: data.query.q, sort: data.query.sort, cursor: data.query.cursor } },
      }),
    );
    return { console, directory, query: data.query };
  });
export const getRealmDirectory = createServerFn({ method: "GET" })
  .validator(tenantInput.extend({ query: directorySearch }))
  .handler(async ({ data }) => {
    const context = await getTenant({ data });
    if (!context.canListRealms) throw notFound();
    const directory = unwrap(
      await managementApi(readConfig(), sessionHandle(getRequest())).GET(
        "/tenants/{tenant_id}/realms/directory",
        {
          params: {
            path: { tenant_id: data.tenantId },
            query: {
              ...data.query,
              status: data.query.status === "all" ? undefined : data.query.status,
            },
          },
        },
      ),
    );
    return { ...context, directory, query: data.query };
  });
export const getRealmCreateContext = createServerFn({ method: "GET" })
  .validator(tenantInput)
  .handler(async ({ data }) => {
    const context = await getTenant({ data });
    if (!context.permissions.includes("realm:write")) throw notFound();
    return context;
  });
