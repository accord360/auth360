import { directorySearch, namedDirectorySearch } from "@/lib/directory-schema";
import { ApiFailure } from "./http.server";
import { createServerFn } from "@tanstack/react-start";
import { notFound } from "@tanstack/react-router";
import { z } from "zod";
import {
  tenantId,
  userId,
  tenantGroupId,
  resourceSetId,
  managementRoleId,
  revision,
  invitationInput,
  managementGroupInput,
  managementGroupSettings,
  resourceSetInput,
  managementRoleInput,
} from "@/lib/management-schema";
import { managementContext } from "./management-context.server";
import { unwrap } from "./api.server";
import { clientError } from "./client-context.server";
import { getTenant } from "./realm.functions";

export const getManagementUsers = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId }))
  .handler(async ({ data }) => {
    const tenant = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const users = unwrap(await api.GET("/tenants/{tenant_id}/users", { params: { path } }));
    const invitations = tenant.permissions.includes("user:write")
      ? unwrap(await api.GET("/tenants/{tenant_id}/invitations", { params: { path } }))
      : [];
    return { ...tenant, users, invitations };
  });
export const getManagementGroups = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId }))
  .handler(async ({ data }) => {
    const tenant = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const groups = unwrap(await api.GET("/tenants/{tenant_id}/groups", { params: { path } }));
    return { ...tenant, groups };
  });
export const getManagementRoles = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId }))
  .handler(async ({ data }) => {
    const tenant = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const roles = unwrap(await api.GET("/tenants/{tenant_id}/roles", { params: { path } }));
    const sets = tenant.permissions.includes("resource:read")
      ? unwrap(await api.GET("/tenants/{tenant_id}/resource-sets", { params: { path } }))
      : [];
    const catalog = tenant.permissions.includes("role:write")
      ? unwrap(await api.GET("/tenants/{tenant_id}/permission-catalog", { params: { path } }))
      : [];
    return { ...tenant, roles, sets, catalog };
  });
export const getResourceSets = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId }))
  .handler(async ({ data }) => {
    const tenant = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const sets = unwrap(await api.GET("/tenants/{tenant_id}/resource-sets", { params: { path } }));
    const roles = tenant.permissions.includes("role:read")
      ? unwrap(await api.GET("/tenants/{tenant_id}/roles", { params: { path } }))
      : [];
    const catalog = tenant.permissions.includes("role:write")
      ? unwrap(await api.GET("/tenants/{tenant_id}/permission-catalog", { params: { path } }))
      : [];
    return { ...tenant, sets, roles, catalog };
  });
export const getManagementUser = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId, userId }))
  .handler(async ({ data }) => {
    const listing = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const user = unwrap(
      await api.GET("/tenants/{tenant_id}/users/{user_id}", {
        params: { path: { ...path, user_id: data.userId } },
      }),
    );
    const roles = listing.permissions.includes("role:read")
      ? unwrap(
          await api.GET("/tenants/{tenant_id}/role-mappings/users", { params: { path } }),
        ).filter((mapping) => mapping.user_id === data.userId)
      : [];
    const groups = listing.permissions.includes("group:read")
      ? unwrap(await api.GET("/tenants/{tenant_id}/groups", { params: { path } }))
      : [];
    const memberships: Array<{ id: string; name: string; status: string }> = [];
    // Bound database fan-out even for a large Tenant directory.
    for (let start = 0; start < groups.length; start += 8) {
      const details = await Promise.all(
        groups.slice(start, start + 8).map((group) =>
          api
            .GET("/tenants/{tenant_id}/groups/{group_id}", {
              params: { path: { ...path, group_id: group.id } },
            })
            .then(unwrap),
        ),
      );
      for (const detail of details)
        if (detail.members.some((member) => member.user_id === data.userId))
          memberships.push(detail.group);
    }
    const inheritedRoles = listing.permissions.includes("role:read")
      ? unwrap(
          await api.GET("/tenants/{tenant_id}/role-mappings/groups", { params: { path } }),
        ).filter((mapping) =>
          memberships.some((group) => group.id === mapping.group_id && group.status === "active"),
        )
      : [];
    return { ...listing, user, roles, memberships, inheritedRoles };
  });
export const getManagementGroup = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId, groupId: tenantGroupId }))
  .handler(async ({ data }) => {
    const tenant = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const detail = unwrap(
      await api.GET("/tenants/{tenant_id}/groups/{group_id}", {
        params: { path: { ...path, group_id: data.groupId } },
      }),
    );
    const users = tenant.permissions.includes("user:read")
      ? unwrap(await api.GET("/tenants/{tenant_id}/users", { params: { path } }))
      : [];
    const roles = tenant.permissions.includes("role:read")
      ? unwrap(
          await api.GET("/tenants/{tenant_id}/role-mappings/groups", { params: { path } }),
        ).filter((mapping) => mapping.group_id === data.groupId)
      : [];
    return { ...tenant, ...detail, users, roles };
  });
export const inviteManagementUser = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, input: invitationInput }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path } };
      const result = unwrap(
        await api.POST("/tenants/{tenant_id}/invitations", {
          params,
          body: { ...data.input, display_name: data.input.display_name || undefined },
        }),
      );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const revokeManagementUser = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, userId: userId }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path, user_id: data.userId } };
      const result = unwrap(
        await api.POST("/tenants/{tenant_id}/users/{user_id}/revoke", { params }),
      );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const createManagementGroup = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, input: managementGroupInput }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path } };
      const result = unwrap(
        await api.POST("/tenants/{tenant_id}/groups", { params, body: data.input }),
      );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const updateManagementGroup = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, groupId: tenantGroupId, input: managementGroupSettings }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path, group_id: data.groupId } };
      const result = unwrap(
        await api.PATCH("/tenants/{tenant_id}/groups/{group_id}", { params, body: data.input }),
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
export const deleteManagementGroup = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, groupId: tenantGroupId }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path, group_id: data.groupId } };
      const result = unwrap(await api.DELETE("/tenants/{tenant_id}/groups/{group_id}", { params }));
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const addManagementGroupMember = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, groupId: tenantGroupId, input: z.object({ user_id: userId }) }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path, group_id: data.groupId } };
      const result = unwrap(
        await api.POST("/tenants/{tenant_id}/groups/{group_id}/users", {
          params,
          body: data.input,
        }),
      );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const removeManagementGroupMember = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, groupId: tenantGroupId, userId: userId }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path, group_id: data.groupId, user_id: data.userId } };
      const result = unwrap(
        await api.DELETE("/tenants/{tenant_id}/groups/{group_id}/users/{user_id}", { params }),
      );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const createResourceSet = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, input: resourceSetInput }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path } };
      const result = unwrap(
        await api.POST("/tenants/{tenant_id}/resource-sets", { params, body: data.input }),
      );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const updateResourceSet = createServerFn({ method: "POST" })
  .validator(
    z.object({
      tenantId,
      setId: resourceSetId,
      input: resourceSetInput.extend({ expected_revision: revision }),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path, resource_set_id: data.setId } };
      const result = unwrap(
        await api.PATCH("/tenants/{tenant_id}/resource-sets/{resource_set_id}", {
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
export const deleteResourceSet = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, setId: resourceSetId }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path, resource_set_id: data.setId } };
      const result = unwrap(
        await api.DELETE("/tenants/{tenant_id}/resource-sets/{resource_set_id}", { params }),
      );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const createManagementRole = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, input: managementRoleInput }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path } };
      const result = unwrap(
        await api.POST("/tenants/{tenant_id}/roles", { params, body: data.input }),
      );
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const updateManagementRole = createServerFn({ method: "POST" })
  .validator(
    z.object({
      tenantId,
      roleId: managementRoleId,
      input: managementRoleInput.omit({ code: true }).extend({ expected_version: revision }),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path, role_id: data.roleId } };
      const result = unwrap(
        await api.PATCH("/tenants/{tenant_id}/roles/{role_id}", { params, body: data.input }),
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
export const deleteManagementRole = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, roleId: managementRoleId }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      const params = { path: { ...path, role_id: data.roleId } };
      const result = unwrap(await api.DELETE("/tenants/{tenant_id}/roles/{role_id}", { params }));
      return { result, error: null };
    } catch (error) {
      return { result: null, error: clientError(error) };
    }
  });
export const resendManagementInvitation = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, invitationId: z.string().regex(/^tin_[A-Za-z0-9_-]+$/) }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      unwrap(
        await api.POST("/tenants/{tenant_id}/invitations/{invitation_id}/resend", {
          params: { path: { ...path, invitation_id: data.invitationId } },
        }),
      );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const revokeManagementInvitation = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, invitationId: z.string().regex(/^tin_[A-Za-z0-9_-]+$/) }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      unwrap(
        await api.POST("/tenants/{tenant_id}/invitations/{invitation_id}/revoke", {
          params: { path: { ...path, invitation_id: data.invitationId } },
        }),
      );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const resolveResourceSet = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId, setId: resourceSetId }))
  .handler(async ({ data }) => {
    const { api, path } = managementContext(data.tenantId);
    return unwrap(
      await api.GET("/tenants/{tenant_id}/resource-sets/{resource_set_id}/resolution", {
        params: { path: { ...path, resource_set_id: data.setId } },
      }),
    );
  });
export const grantManagementUserRole = createServerFn({ method: "POST" })
  .validator(
    z.object({
      tenantId,
      input: z.object({
        user_id: userId,
        role_id: managementRoleId,
        resource_set_id: resourceSetId,
        expected_resource_set_revision: revision,
      }),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      unwrap(
        await api.POST("/tenants/{tenant_id}/role-mappings/users", {
          params: { path },
          body: data.input,
        }),
      );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const revokeManagementUserRole = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, mappingId: z.string().regex(/^urm_[A-Za-z0-9_-]+$/) }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      unwrap(
        await api.POST("/tenants/{tenant_id}/role-mappings/users/{mapping_id}/revoke", {
          params: { path: { ...path, mapping_id: data.mappingId } },
        }),
      );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const grantManagementGroupRole = createServerFn({ method: "POST" })
  .validator(
    z.object({
      tenantId,
      input: z.object({
        group_id: tenantGroupId,
        role_id: managementRoleId,
        resource_set_id: resourceSetId,
        expected_resource_set_revision: revision,
      }),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      unwrap(
        await api.POST("/tenants/{tenant_id}/role-mappings/groups", {
          params: { path },
          body: data.input,
        }),
      );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });
export const revokeManagementGroupRole = createServerFn({ method: "POST" })
  .validator(z.object({ tenantId, mappingId: z.string().regex(/^grm_[A-Za-z0-9_-]+$/) }))
  .handler(async ({ data }) => {
    try {
      const { api, path } = managementContext(data.tenantId);
      unwrap(
        await api.POST("/tenants/{tenant_id}/role-mappings/groups/{mapping_id}/revoke", {
          params: { path: { ...path, mapping_id: data.mappingId } },
        }),
      );
      return { error: null };
    } catch (error) {
      return { error: clientError(error) };
    }
  });

export const getManagementUserDirectory = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId, query: namedDirectorySearch }))
  .handler(async ({ data }) => {
    const tenant = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const directory = unwrap(
      await api.GET("/tenants/{tenant_id}/users/directory", {
        params: {
          path,
          query: { q: data.query.q, sort: data.query.sort, cursor: data.query.cursor },
        },
      }),
    );
    const invitations = tenant.permissions.includes("user:write")
      ? unwrap(await api.GET("/tenants/{tenant_id}/invitations", { params: { path } }))
      : [];
    return { ...tenant, directory, invitations, query: data.query };
  });
export const getManagementGroupDirectory = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId, query: directorySearch }))
  .handler(async ({ data }) => {
    const tenant = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const directory = unwrap(
      await api.GET("/tenants/{tenant_id}/groups/directory", {
        params: {
          path,
          query: {
            ...data.query,
            status: data.query.status === "all" ? undefined : data.query.status,
          },
        },
      }),
    );
    return { ...tenant, directory, query: data.query };
  });
export const getManagementCreateContext = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId, kind: z.enum(["users", "groups"]) }))
  .handler(async ({ data }) => {
    const tenant = await getTenant({ data });
    if (!tenant.permissions.includes(data.kind === "users" ? "user:write" : "group:write"))
      throw notFound();
    return tenant;
  });

export const getResourceSetDirectory = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId, query: namedDirectorySearch }))
  .handler(async ({ data }) => {
    const context = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const directory = unwrap(
      await api.GET("/tenants/{tenant_id}/resource-sets/directory", {
        params: {
          path,
          query: { q: data.query.q, sort: data.query.sort, cursor: data.query.cursor },
        },
      }),
    );
    return { ...context, directory, query: data.query };
  });
export const getManagementRoleDirectory = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId, query: namedDirectorySearch }))
  .handler(async ({ data }) => {
    const context = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const directory = unwrap(
      await api.GET("/tenants/{tenant_id}/roles/directory", {
        params: {
          path,
          query: { q: data.query.q, sort: data.query.sort, cursor: data.query.cursor },
        },
      }),
    );
    return { ...context, directory, query: data.query };
  });
export const getResourceSet = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId, setId: resourceSetId }))
  .handler(async ({ data }) => {
    const context = await getTenant({ data });
    const { api, path } = managementContext(data.tenantId);
    const set = unwrap(
      await api.GET("/tenants/{tenant_id}/resource-sets/{resource_set_id}", {
        params: { path: { ...path, resource_set_id: data.setId } },
      }),
    );
    return { ...context, set };
  });
export const getManagementRole = createServerFn({ method: "GET" })
  .validator(z.object({ tenantId, roleId: managementRoleId }))
  .handler(async ({ data }) => {
    const context = await getManagementRoles({ data });
    const { api, path } = managementContext(data.tenantId);
    const role = unwrap(
      await api.GET("/tenants/{tenant_id}/roles/{role_id}", {
        params: { path: { ...path, role_id: data.roleId } },
      }),
    );
    return { ...context, role };
  });
