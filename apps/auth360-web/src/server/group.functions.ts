import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { clientScope } from "@/lib/client-schema";
import { groupId, groupInput, groupSettings } from "@/lib/group-schema";
import { realmUserId } from "@/lib/resource-schema";
import { clientContext, clientError } from "./client-context.server";
import { managementApi, standaloneApi, unwrap } from "./api.server";
import { getRealm } from "./realm.functions";
import { ApiFailure } from "./http.server";

export const getGroups = createServerFn({ method: "GET" })
  .validator(clientScope)
  .handler(async ({ data }) => {
    const realm = await getRealm({ data });
    const { config, session, path } = clientContext(data);
    const groups =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/groups",
              { params: { path } },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/groups", {
              params: { path },
            }),
          );
    return { ...realm, groups };
  });
export const getGroup = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ groupId }))
  .handler(async ({ data }) => {
    const realm = await getRealm({ data });
    const { config, session, path } = clientContext(data);
    const params = { path: { ...path, group_id: data.groupId } };
    const detail =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/groups/{group_id}", {
              params,
            }),
          );
    let users: Array<{ id: string; display_name: string; status: string }> = [];
    try {
      users =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).GET(
                "/tenants/{tenant_id}/realms/{realm_id}/users",
                { params: { path } },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).GET("/realm/{realm_id}/users", {
                params: { path },
              }),
            );
    } catch (error) {
      if (!(error instanceof ApiFailure && error.status === 403)) throw error;
    }
    return { ...realm, ...detail, users };
  });
export const createGroup = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, input: groupInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const group =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).POST(
                "/tenants/{tenant_id}/realms/{realm_id}/groups",
                { params: { path }, body: data.input },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).POST("/realm/{realm_id}/groups", {
                params: { path },
                body: data.input,
              }),
            );
      return { id: group.id, error: null };
    } catch (error) {
      return { id: null, error: clientError(error) };
    }
  });
export const updateGroup = createServerFn({ method: "POST" })
  .validator(
    z.object({
      scope: clientScope,
      groupId,
      revision: z.number().int().positive().safe(),
      input: groupSettings,
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, group_id: data.groupId } };
      const body = { ...data.input, expected_revision: data.revision };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).PATCH(
            "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}",
            { params, body },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).PATCH("/realm/{realm_id}/groups/{group_id}", {
            params,
            body,
          }),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const deleteGroup = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, groupId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, group_id: data.groupId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).DELETE(
            "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}",
            { params },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).DELETE("/realm/{realm_id}/groups/{group_id}", {
            params,
          }),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const setGroupMember = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, groupId, userId: realmUserId, add: z.boolean() }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, group_id: data.groupId, realm_user_id: data.userId } };
      const body = { realm_user_id: data.userId };
      if (config.mode === "management") {
        const api = managementApi(config, session);
        if (data.add)
          unwrap(
            await api.POST("/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/users", {
              params,
              body,
            }),
          );
        else
          unwrap(
            await api.DELETE(
              "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/users/{realm_user_id}",
              { params },
            ),
          );
      } else {
        const api = standaloneApi(config, session);
        if (data.add)
          unwrap(await api.POST("/realm/{realm_id}/groups/{group_id}/users", { params, body }));
        else
          unwrap(
            await api.DELETE("/realm/{realm_id}/groups/{group_id}/users/{realm_user_id}", {
              params,
            }),
          );
      }
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
