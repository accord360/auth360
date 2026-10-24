import { getSessions } from "./operations.functions";
import { directorySearch } from "@/lib/directory-schema";
import { createServerFn } from "@tanstack/react-start";
import { notFound } from "@tanstack/react-router";
import { ApiFailure } from "./http.server";
import { z } from "zod";
import { clientScope } from "@/lib/client-schema";
import {
  realmUserSettings,
  realmIdentifierInput,
  realmUserInput,
  realmUserId,
} from "@/lib/resource-schema";
import { getRealm } from "./realm.functions";
import { clientContext, clientError } from "./client-context.server";
import { managementApi, standaloneApi, unwrap } from "./api.server";

export const getRealmUserContext = createServerFn({ method: "GET" })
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
    return {
      ...realm,
      canManage: !data.tenantId || permissions.includes("user:write"),
      canRecover: !data.tenantId || permissions.includes("user_credentials:write"),
    };
  });
export const getRealmUser = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ userId: realmUserId }))
  .handler(async ({ data }) => {
    const listing = await getRealmUsers({ data });
    const { config, session, path } = clientContext(data);
    const params = { path: { ...path, realm_user_id: data.userId } };
    try {
      const user =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).GET(
                "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}",
                { params },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).GET("/realm/{realm_id}/users/{realm_user_id}", {
                params,
              }),
            );
      return {
        ...listing,
        user,
        sessions: await getSessions({
          data: { scope: { tenantId: data.tenantId, realmId: data.realmId, realmUserId: user.id } },
        }),
      };
    } catch (error) {
      if (error instanceof ApiFailure && [403, 404].includes(error.status)) throw notFound();
      throw error;
    }
  });
export const createRealmUser = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, input: realmUserInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const result =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).POST(
                "/tenants/{tenant_id}/realms/{realm_id}/users",
                { params: { path }, body: data.input },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).POST("/realm/{realm_id}/users", {
                params: { path },
                body: data.input,
              }),
            );
      return { id: result.id, error: null };
    } catch (error) {
      return { id: null, error: clientError(error) };
    }
  });
export const startRealmRecovery = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, userId: realmUserId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, realm_user_id: data.userId } };
      const result =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).POST(
                "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/recovery",
                { params },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).POST(
                "/realm/{realm_id}/users/{realm_user_id}/recovery",
                { params },
              ),
            );
      return {
        error:
          result.delivery === "sent" ? null : "The link could not be delivered. Retry this action.",
      };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const updateRealmUser = createServerFn({ method: "POST" })
  .validator(
    z.object({
      scope: clientScope,
      userId: realmUserId,
      revision: z.number().int().positive().safe(),
      input: realmUserSettings,
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, realm_user_id: data.userId } };
      const body = {
        ...data.input,
        status: data.input.status === "unchanged" ? undefined : data.input.status,
        expected_revision: data.revision,
      };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).PATCH(
            "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}",
            { params, body },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).PATCH("/realm/{realm_id}/users/{realm_user_id}", {
            params,
            body,
          }),
        );
      return { error: null, conflict: false };
    } catch (error) {
      return {
        error: clientError(error),
        conflict: error instanceof ApiFailure && error.status === 409,
      };
    }
  });
export const addRealmIdentifier = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, userId: realmUserId, input: realmIdentifierInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, realm_user_id: data.userId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).POST(
            "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/identifiers",
            { params, body: data.input },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).POST(
            "/realm/{realm_id}/users/{realm_user_id}/identifiers",
            { params, body: data.input },
          ),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const getRealmUsers = getRealmUserContext;

export const getRealmUserDirectory = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ query: directorySearch }))
  .handler(async ({ data }) => {
    const context = await getRealmUserContext({ data });
    const { config, session, path } = clientContext(data);
    const params = {
      path,
      query: {
        q: data.query.q,
        sort: data.query.sort,
        cursor: data.query.cursor,
        status: data.query.status === "all" ? undefined : data.query.status,
      },
    };
    const directory =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/users/directory",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/users/directory", {
              params,
            }),
          );
    return { ...context, directory, query: data.query };
  });

export const deleteRealmUser = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, userId: realmUserId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, realm_user_id: data.userId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).DELETE(
            "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}",
            { params },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).DELETE("/realm/{realm_id}/users/{realm_user_id}", {
            params,
          }),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
