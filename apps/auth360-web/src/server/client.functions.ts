import { createServerFn } from "@tanstack/react-start";
import { directorySearch } from "@/lib/directory-schema";
import { z } from "zod";
import {
  clientScope,
  clientId,
  createClientInput,
  updateClientInput,
  callbackInput,
} from "@/lib/client-schema";
import { getRealm } from "./realm.functions";
import { managementApi, standaloneApi, unwrap } from "./api.server";
import { clientContext, clientError } from "./client-context.server";
import { ApiFailure } from "./http.server";
import { realmUserId, scopeId } from "@/lib/resource-schema";

export const getClientContext = createServerFn({ method: "GET" })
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
      permissions,
      canManage: !data.tenantId || permissions.includes("client:write"),
    };
  });
export const getClientDirectory = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ query: directorySearch }))
  .handler(async ({ data }) => {
    const context = await getClientContext({ data });
    const { config, session, path } = clientContext(data);
    const query = {
      ...data.query,
      status: data.query.status === "all" ? undefined : data.query.status,
    };
    const params = { path, query };
    const directory =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/directory",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET("/realm/{realm_id}/oauth-clients/directory", {
              params,
            }),
          );
    return { ...context, directory, query: data.query };
  });
export const getClient = createServerFn({ method: "GET" })
  .validator(clientScope.extend({ clientId }))
  .handler(async ({ data }) => {
    const listing = await getClientContext({ data });
    const { config, session, path } = clientContext(data);
    const params = { path: { ...path, client_id: data.clientId } };
    const client =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET(
              "/realm/{realm_id}/oauth-clients/{client_id}",
              { params },
            ),
          );

    const credentials =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET(
              "/realm/{realm_id}/oauth-clients/{client_id}/credentials",
              { params },
            ),
          );
    const access =
      config.mode === "management"
        ? unwrap(
            await managementApi(config, session).GET(
              "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access",
              { params },
            ),
          )
        : unwrap(
            await standaloneApi(config, session).GET(
              "/realm/{realm_id}/clients/{client_id}/access",
              { params },
            ),
          );
    const canReadUsers = !data.tenantId || listing.permissions.includes("user:read");
    const users = canReadUsers
      ? config.mode === "management"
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
          )
      : [];
    let groups: Array<{ id: string; name: string; status: string }> = [];
    try {
      groups =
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
    } catch (error) {
      if (!(error instanceof ApiFailure && error.status === 403)) throw error;
    }
    return { ...listing, client, credentials, access, users, groups };
  });
export const createClient = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, input: createClientInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const body = {
        ...data.input,
        callback_uri:
          data.input.application_type === "machine_to_machine"
            ? undefined
            : data.input.callback_uri,
      };
      const client =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).POST(
                "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients",
                { params: { path }, body },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).POST("/realm/{realm_id}/oauth-clients", {
                params: { path },
                body,
              }),
            );
      return { id: client.id, error: null };
    } catch (error) {
      return { id: null, error: clientError(error) };
    }
  });
export const updateClient = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, clientId, input: updateClientInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, client_id: data.clientId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).PATCH(
            "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}",
            { params, body: data.input },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).PATCH(
            "/realm/{realm_id}/oauth-clients/{client_id}",
            { params, body: data.input },
          ),
        );
      return { error: null, conflict: false };
    } catch (error) {
      return {
        error: clientError(error),
        conflict: error instanceof ApiFailure && error.status === 409,
      };
    }
  });
export const addCallback = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, clientId, uri: callbackInput }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, client_id: data.clientId } };
      const body = { redirect_uri: data.uri };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).POST(
            "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/redirect-uris",
            { params, body },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).POST(
            "/realm/{realm_id}/oauth-clients/{client_id}/redirect-uris",
            { params, body },
          ),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const removeCallback = createServerFn({ method: "POST" })
  .validator(
    z.object({
      scope: clientScope,
      clientId,
      redirectId: z.string().regex(/^rdu_[A-Za-z0-9_-]+$/),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = {
        path: { ...path, client_id: data.clientId, redirect_uri_id: data.redirectId },
      };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).DELETE(
            "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/redirect-uris/{redirect_uri_id}",
            { params },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).DELETE(
            "/realm/{realm_id}/oauth-clients/{client_id}/redirect-uris/{redirect_uri_id}",
            { params },
          ),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const createClientCredential = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, clientId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, client_id: data.clientId } };
      const body = { expires_at: null };
      const credential =
        config.mode === "management"
          ? unwrap(
              await managementApi(config, session).POST(
                "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials",
                { params, body },
              ),
            )
          : unwrap(
              await standaloneApi(config, session).POST(
                "/realm/{realm_id}/oauth-clients/{client_id}/credentials",
                { params, body },
              ),
            );
      // This one-time mutation response is never included in GET/SSR loader data.
      return { credential, error: null };
    } catch (error) {
      return { credential: null, error: clientError(error) };
    }
  });
export const revokeClientCredential = createServerFn({ method: "POST" })
  .validator(
    z.object({
      scope: clientScope,
      clientId,
      credentialId: z.string().regex(/^crd_[A-Za-z0-9_-]+$/),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = {
        path: { ...path, client_id: data.clientId, credential_id: data.credentialId },
      };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).POST(
            "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials/{credential_id}/revoke",
            { params },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).POST(
            "/realm/{realm_id}/oauth-clients/{client_id}/credentials/{credential_id}/revoke",
            { params },
          ),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const setClientScope = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, clientId, scopeId, grant: z.boolean() }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, client_id: data.clientId, scope_id: data.scopeId } };
      if (config.mode === "management") {
        const api = managementApi(config, session);
        if (data.grant)
          unwrap(
            await api.POST(
              "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}",
              { params },
            ),
          );
        else
          unwrap(
            await api.DELETE(
              "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}",
              { params },
            ),
          );
      } else {
        const api = standaloneApi(config, session);
        if (data.grant)
          unwrap(
            await api.POST("/realm/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}", {
              params,
            }),
          );
        else
          unwrap(
            await api.DELETE("/realm/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}", {
              params,
            }),
          );
      }
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const setClientUserAccess = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, clientId, userId: realmUserId, grant: z.boolean() }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, client_id: data.clientId, realm_user_id: data.userId } };
      if (config.mode === "management") {
        const api = managementApi(config, session);
        if (data.grant)
          unwrap(
            await api.POST(
              "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/users",
              { params, body: { realm_user_id: data.userId } },
            ),
          );
        else
          unwrap(
            await api.POST(
              "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/users/{realm_user_id}/revoke",
              { params },
            ),
          );
      } else {
        const api = standaloneApi(config, session);
        if (data.grant)
          unwrap(
            await api.POST("/realm/{realm_id}/clients/{client_id}/access/users", {
              params,
              body: { realm_user_id: data.userId },
            }),
          );
        else
          unwrap(
            await api.POST(
              "/realm/{realm_id}/clients/{client_id}/access/users/{realm_user_id}/revoke",
              { params },
            ),
          );
      }
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const setClientGroupAccess = createServerFn({ method: "POST" })
  .validator(
    z.object({
      scope: clientScope,
      clientId,
      groupId: z.string().regex(/^rgrp_[A-Za-z0-9_-]+$/),
      grant: z.boolean(),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, client_id: data.clientId, realm_group_id: data.groupId } };
      const body = { realm_group_id: data.groupId };
      if (config.mode === "management") {
        const api = managementApi(config, session);
        if (data.grant)
          unwrap(
            await api.POST(
              "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/groups",
              { params, body },
            ),
          );
        else
          unwrap(
            await api.POST(
              "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}/revoke",
              { params },
            ),
          );
      } else {
        const api = standaloneApi(config, session);
        if (data.grant)
          unwrap(
            await api.POST("/realm/{realm_id}/clients/{client_id}/access/groups", { params, body }),
          );
        else
          unwrap(
            await api.POST(
              "/realm/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}/revoke",
              { params },
            ),
          );
      }
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const deleteClient = createServerFn({ method: "POST" })
  .validator(z.object({ scope: clientScope, clientId: clientId }))
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const params = { path: { ...path, client_id: data.clientId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).DELETE(
            "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}",
            { params },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).DELETE(
            "/realm/{realm_id}/oauth-clients/{client_id}",
            { params },
          ),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
