import { ApiFailure } from "./http.server";
import { getRealmFeatureContext } from "./realm-console.functions";
import { namedDirectorySearch } from "@/lib/directory-schema";
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { clientScope } from "@/lib/client-schema";
import { groupId } from "@/lib/group-schema";
import { realmUserId } from "@/lib/resource-schema";
import { roleId, roleInput, permissionInput } from "@/lib/role-schema";
import { clientContext, clientError } from "./client-context.server";
import { managementApi, standaloneApi, unwrap } from "./api.server";

export const getRoles = createServerFn({ method: "GET" })
  .validator(clientScope)
  .handler(async ({ data }) => {
    const realm = await getRealmFeatureContext({ data: { ...data, feature: "roles" } });
    const { config, session, path } = clientContext(data);
    const roles =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/roles",
              { params: { path } },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/roles", {
              params: { path },
            }),
          );
    const permissions =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/permissions",
              { params: { path } },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/permissions", {
              params: { path },
            }),
          );
    return { ...realm, roles, permissions };
  });
export const definePermission = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, input: permissionInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path } };
      const result =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).POST(
                "/tenants/{tenant_id}/realms/{realm_id}/permissions",
                { params, body: data.input },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).POST("/realm/{realm_id}/permissions", {
                params,
                body: data.input,
              }),
            );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const createRole = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, input: roleInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path } };
      const result =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).POST(
                "/tenants/{tenant_id}/realms/{realm_id}/roles",
                { params, body: data.input },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).POST("/realm/{realm_id}/roles", {
                params,
                body: data.input,
              }),
            );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const updateRole = createServerFn({ method: "POST" })
  .validator(
    z.object({
      scope: clientScope,
      roleId,
      input: roleInput
        .omit({ code: true })
        .extend({ expected_revision: z.number().int().positive().safe() }),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, role_id: data.roleId } };
      const result =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).PATCH(
                "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}",
                { params, body: data.input },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).PATCH("/realm/{realm_id}/roles/{role_id}", {
                params,
                body: data.input,
              }),
            );
      return { result, error: null, conflict: false };
    } catch (error) {
      return {
        result: null,
        error: clientError(error),
        conflict: error instanceof ApiFailure && error.status === 409,
      };
    }
  });
export const deleteRole = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, roleId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, role_id: data.roleId } };
      const result =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).DELETE(
                "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}",
                { params },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).DELETE("/realm/{realm_id}/roles/{role_id}", {
                params,
              }),
            );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const grantUserRole = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, roleId, subjectId: realmUserId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, role_id: data.roleId, realm_user_id: data.subjectId } };
      const body = { realm_user_id: data.subjectId };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).POST(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/users",
            { params, body },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).POST("/realm/{realm_id}/roles/{role_id}/users", {
            params,
            body,
          }),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const revokeUserRole = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, roleId, subjectId: realmUserId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, role_id: data.roleId, realm_user_id: data.subjectId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).POST(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/users/{realm_user_id}/revoke",
            { params },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).POST(
            "/realm/{realm_id}/roles/{role_id}/users/{realm_user_id}/revoke",
            { params },
          ),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const grantGroupRole = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, roleId, subjectId: groupId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, role_id: data.roleId, realm_group_id: data.subjectId } };
      const body = { realm_group_id: data.subjectId };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).POST(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/groups",
            { params, body },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).POST("/realm/{realm_id}/roles/{role_id}/groups", {
            params,
            body,
          }),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const revokeGroupRole = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, roleId, subjectId: groupId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, role_id: data.roleId, realm_group_id: data.subjectId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).POST(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/groups/{realm_group_id}/revoke",
            { params },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).POST(
            "/realm/{realm_id}/roles/{role_id}/groups/{realm_group_id}/revoke",
            { params },
          ),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const getEffectiveAuthority = createServerFn({ method: "GET" })
  .validator(z.object({ scope: clientScope, userId: realmUserId }))
  .handler(async ({ data }) => {
    const { config, session, path } = clientContext(data.scope);
    const params = { path, query: { realm_user_id: data.userId } };
    return config.mode === "management"
      ? unwrap(
          await managementApi(config, session).GET(
            "/tenants/{tenant_id}/realms/{realm_id}/effective-authority",
            { params },
          ),
        )
      : unwrap(
          await standaloneApi(config, session).GET("/realm/{realm_id}/effective-authority", {
            params,
          }),
        );
  });

export const getRoleDirectory = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ query: namedDirectorySearch }))
  .handler(async ({ data }) => {
    const context = await getRealmFeatureContext({ data: { ...data, feature: "roles" } });
    const { config, session, path } = clientContext(data);
    const params = {
      path,
      query: { q: data.query.q, sort: data.query.sort, cursor: data.query.cursor },
    };
    const directory =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/roles/directory",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/roles/directory", {
              params,
            }),
          );
    return { ...context, directory, query: data.query };
  });
export const getRole = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ roleId }))
  .handler(async ({ data }) => {
    const context = await getRoles({ data });
    const { config, session, path } = clientContext(data);
    const params = { path: { ...path, role_id: data.roleId } };
    const role =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/roles/{role_id}", {
              params,
            }),
          );
    return { ...context, role };
  });
