import { createServerFn } from "@tanstack/react-start";
import { notFound } from "@tanstack/react-router";
import { clientScope } from "@/lib/client-schema";
import {
  resourceId,
  resourceInput,
  scopeInput,
  scopeId,
  resourceSettings,
} from "@/lib/resource-schema";
import { clientContext, clientError } from "./client-context.server";
import { getRealm } from "./realm.functions";
import { managementApi, standaloneApi, unwrap } from "./api.server";
import { z } from "zod";

export const getResources = createServerFn({ method: "GET" })
  .validator(clientScope)
  .handler(async ({ data }) => {
    const realm = await getRealm({ data });
    const { config, session, path } = clientContext(data);
    const resources =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/resources",
              { params: { path } },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/resources", {
              params: { path },
            }),
          );
    const permissions = data.tenantId
      ? unwrap(
          await managementApi(config, session).GET("/tenants/{tenant_id}/permissions", {
            params: { path: { tenant_id: data.tenantId } },
          }),
        ).permissions
      : [];
    return {
      ...realm,
      resources,
      canManage: !data.tenantId || permissions.includes("resource:write"),
    };
  });
export const getResource = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ resourceId }))
  .handler(async ({ data }) => {
    const listing = await getResources({ data });
    const resource = listing.resources.find((item) => item.id === data.resourceId);
    if (!resource) throw notFound();
    return { ...listing, resource };
  });
export const createResource = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, input: resourceInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const body = { ...data.input, require_dpop: false };
      const result =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).POST(
                "/tenants/{tenant_id}/realms/{realm_id}/resources",
                { params: { path }, body },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).POST("/realm/{realm_id}/resources", {
                params: { path },
                body,
              }),
            );
      return { id: result.id, error: null };
    } catch (error) {
      return { id: null, error: clientError(error) };
    }
  });
export const createScope = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, resourceId, input: scopeInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, resource_id: data.resourceId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).POST(
            "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes",
            { params, body: data.input },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).POST(
            "/realm/{realm_id}/resources/{resource_id}/scopes",
            { params, body: data.input },
          ),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const updateResource = createServerFn({ method: "POST" })
  .validator(
    z.object({
      scope: clientScope,
      resourceId,
      input: resourceSettings.extend({ expected_revision: z.number().int().positive().safe() }),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, resource_id: data.resourceId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).PATCH(
            "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}",
            { params, body: data.input },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).PATCH("/realm/{realm_id}/resources/{resource_id}", {
            params,
            body: data.input,
          }),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const deleteResource = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, resourceId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, resource_id: data.resourceId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).DELETE(
            "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}",
            { params },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).DELETE("/realm/{realm_id}/resources/{resource_id}", {
            params,
          }),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const updateScope = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, resourceId, scopeId, input: scopeInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, resource_id: data.resourceId, scope_id: data.scopeId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).PATCH(
            "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}",
            { params, body: data.input },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).PATCH(
            "/realm/{realm_id}/resources/{resource_id}/scopes/{scope_id}",
            { params, body: data.input },
          ),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const deleteScope = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, resourceId, scopeId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, resource_id: data.resourceId, scope_id: data.scopeId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).DELETE(
            "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}",
            { params },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).DELETE(
            "/realm/{realm_id}/resources/{resource_id}/scopes/{scope_id}",
            { params },
          ),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
