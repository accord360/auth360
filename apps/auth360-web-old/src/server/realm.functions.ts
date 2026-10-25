import { getOperations } from "./operations.functions";
import { rememberRealmContext } from "./console-context.server";
import { clientContext, clientError } from "./client-context.server";
import { createServerFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { notFound } from "@tanstack/react-router";
import { z } from "zod";
import { getConsole } from "./console.functions";
import { readConfig } from "./config.server";
import { sessionHandle } from "./auth.server";
import { managementApi, standaloneApi, unwrap } from "./api.server";
import { ApiFailure } from "./http.server";
import { realmInput, realmSecurityInput } from "@/lib/realm-schema";
import { clientScope } from "@/lib/client-schema";

const tenantId = z.string().regex(/^tnt_[A-Za-z0-9_-]+$/);
const realmId = z.string().regex(/^rlm_[A-Za-z0-9_-]+$/);
async function canManageCustody(
  config: ReturnType<typeof readConfig>,
  session: string,
  path: { tenant_id: string; realm_id: string },
) {
  try {
    if (config.mode === "management")
      unwrap(
        await managementApi(config, session).GET("/tenants/{tenant_id}/realms/{realm_id}/custody", {
          params: { path },
        }),
      );
    else
      unwrap(
        await standaloneApi(config, session).GET("/realm/{realm_id}/custody", { params: { path } }),
      );
    return true;
  } catch (error) {
    if (error instanceof ApiFailure && [403, 404].includes(error.status)) return false;
    throw error;
  }
}

export const getTenant = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId }))
  .handler(async ({ data }) => {
    const console = await getConsole({
      data: data.tenantId ? { tenantId: data.tenantId } : undefined,
    });
    const config = readConfig();
    if (config.mode !== "management") throw notFound();
    const api = managementApi(config, sessionHandle(getRequest()));
    try {
      const tenant = unwrap(
        await api.GET("/tenants/{tenant_id}/context", {
          params: { path: { tenant_id: data.tenantId } },
        }),
      );
      const authority = unwrap(
        await api.GET("/tenants/{tenant_id}/permissions", {
          params: { path: { tenant_id: data.tenantId } },
        }),
      );
      let canListRealms = authority.permissions.includes("realm:read");
      // The permission list is a union across resource sets. Holding a code
      // over individual Realms does not authorize the Tenant-wide directory.
      let realms: Array<
        import("@auth360/api-client/managed").components["schemas"]["TenantRealm"]
      > = [];
      if (canListRealms) {
        try {
          realms = unwrap(
            await api.GET("/tenants/{tenant_id}/realms/directory", {
              params: { path: { tenant_id: data.tenantId } },
            }),
          ).items;
        } catch (error) {
          if (!(error instanceof ApiFailure && [403, 404].includes(error.status))) throw error;
          // Recheck membership so revocation during the reads still fails closed.
          unwrap(
            await api.GET("/tenants/{tenant_id}/context", {
              params: { path: { tenant_id: data.tenantId } },
            }),
          );
          canListRealms = false;
        }
      }
      return {
        console,
        tenant,
        permissions: authority.permissions,
        realms,
        canListRealms,
        operations: await getOperations({ data: { tenantId: data.tenantId } }),
      };
    } catch (error) {
      if (error instanceof ApiFailure && [403, 404].includes(error.status)) throw notFound();
      throw new Error("Unable to load this Tenant. Try again.");
    }
  });

export const createRealm = createServerFn({ method: "POST" })
  .validator(realmInput.extend({ tenantId }))
  .handler(async ({ data }) => {
    const config = readConfig();
    if (config.mode !== "management")
      return { id: null, error: "Realm creation is unavailable in this deployment." };
    try {
      const api = managementApi(config, sessionHandle(getRequest()));
      const realm = unwrap(
        await api.POST("/tenants/{tenant_id}/realms", {
          params: { path: { tenant_id: data.tenantId } },
          body: { name: data.name, slug: data.slug },
        }),
      );
      return { id: realm.id, error: null };
    } catch (error) {
      return {
        id: null,
        error:
          error instanceof ApiFailure ? error.message : "Unable to create this Realm. Try again.",
      };
    }
  });

export const getRealm = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId: tenantId.optional(), realmId }))
  .handler(async ({ data }) => {
    const console = await getConsole({
      data: data.tenantId ? { tenantId: data.tenantId } : undefined,
    });
    const config = readConfig();
    const session = sessionHandle(getRequest());
    try {
      if (config.mode === "management") {
        if (!data.tenantId) throw notFound();
        const api = managementApi(config, session);
        const summary = unwrap(
          await api.GET("/tenants/{tenant_id}/realms/{realm_id}/onboarding", {
            params: { path: { tenant_id: data.tenantId, realm_id: data.realmId } },
          }),
        );
        const authority = unwrap(
          await api.GET("/tenants/{tenant_id}/permissions", {
            params: { path: { tenant_id: data.tenantId } },
          }),
        );
        rememberRealmContext(console.identity.userId, data.tenantId, summary.realm.id);
        return {
          console: { ...console, activeRealm: { id: summary.realm.id, name: summary.realm.name } },
          summary,
          operations: await getOperations({ data }),
          tenantId: data.tenantId,
          canManageRealm: authority.permissions.includes("realm:write"),
          canManageCustody: await canManageCustody(config, session, {
            tenant_id: data.tenantId,
            realm_id: data.realmId,
          }),
        };
      }
      if (data.tenantId || data.realmId !== config.realmId) throw notFound();
      const summary = unwrap(
        await standaloneApi(config, session).GET("/realm/{realm_id}/onboarding", {
          params: { path: { realm_id: data.realmId } },
        }),
      );
      return {
        console,
        summary,
        tenantId: undefined,
        canManageRealm: true,
        canManageCustody: await canManageCustody(config, session, {
          tenant_id: "",
          realm_id: data.realmId,
        }),
        operations: await getOperations({ data }),
      };
    } catch (error) {
      if (error instanceof ApiFailure && [403, 404].includes(error.status)) throw notFound();
      if (error && typeof error === "object" && "isNotFound" in error) throw error;
      throw new Error("Unable to load this Realm. Try again.");
    }
  });

export const activateSigningKey = createServerFn({ method: "POST" })
  .validator(clientScope)
  .handler(async ({ data }) => {
    const config = readConfig();
    if (
      config.mode === "management"
        ? !data.tenantId
        : Boolean(data.tenantId) || data.realmId !== config.realmId
    )
      return { error: "This Realm is unavailable." };
    try {
      const session = sessionHandle(getRequest());
      const params = { path: { tenant_id: data.tenantId ?? "", realm_id: data.realmId } };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).POST(
            "/tenants/{tenant_id}/realms/{realm_id}/signing-keys",
            { params },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).POST("/realm/{realm_id}/signing-keys", { params }),
        );
      return { error: null };
    } catch (error) {
      return {
        error:
          error instanceof ApiFailure && error.code === "CONFIGURATION_ERROR"
            ? "Signing-key generation is unavailable. Ask your deployment administrator to configure the signing backend, then retry."
            : error instanceof ApiFailure
              ? error.message
              : "Unable to activate a signing key. Try again.",
      };
    }
  });

export const updateRealmSecurity = createServerFn({ method: "POST" })
  .validator(
    z.object({
      scope: clientScope,
      revision: z.number().int().positive().safe(),
      input: realmSecurityInput,
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { config, session, path } = clientContext(data.scope);
      const body = { expected_revision: data.revision, security: data.input };
      if (config.mode === "management")
        unwrap(
          await managementApi(config, session).PATCH(
            "/tenants/{tenant_id}/realms/{realm_id}/security",
            { params: { path }, body },
          ),
        );
      else
        unwrap(
          await standaloneApi(config, session).PATCH("/realm/{realm_id}/security", {
            params: { path },
            body,
          }),
        );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const renameRealm = createServerFn({ method: "POST" })
  .validator(
    clientScope.extend({ name: realmInput.shape.name, revision: z.number().int().nonnegative() }),
  )
  .handler(async ({ data }) => {
    const { config, session, path } = clientContext(data);
    if (config.mode !== "management")
      return { error: "Realm naming is managed by the standalone deployment configuration." };
    try {
      unwrap(
        await managementApi(config, session).PATCH("/tenants/{tenant_id}/realms/{realm_id}", {
          params: { path },
          body: { name: data.name, expected_config_revision: data.revision },
        }),
      );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
