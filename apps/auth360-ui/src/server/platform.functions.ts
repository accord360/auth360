import type { components } from "@auth360/platform-api-client";
import type { Workspace } from "./platform.server";
import { createServerFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { loadMe, landingSession } from "./platform.server";
export const getMe = createServerFn({ method: "GET" })
  .validator(z.object({ after: z.string().uuid().optional() }).optional())
  .handler(({ data }) => loadMe(getRequest(), data?.after));
import { z } from "zod";
import { api } from "./platform.server";
const workspace = z.string().uuid();
export const getWorkspace = createServerFn({ method: "GET" })
  .validator(z.object({ workspace, after: z.string().uuid().optional() }))
  .handler(async ({ data }) => {
    const request = getRequest();
    const current = await loadWorkspace(request, data.workspace);
    const response = await api(
      request,
      `/v1/workspaces/${data.workspace}/deployments${data.after ? `?after=${data.after}` : ""}`,
    );
    if (response.status !== 200) throw new Error("Deployments unavailable");
    return {
      workspace: current,
      items: response.value.items as Deployment[],
      nextCursor: response.value.next_cursor as string | null,
    };
  });
export type Deployment = components["schemas"]["Deployment"];
export const createDeployment = createServerFn({ method: "POST" })
  .validator(
    z.object({
      workspace,
      name: z.string().trim().min(1).max(120),
      administrator_identifier: z.string().email().max(320),
      idempotency_key: z.string().uuid(),
    }),
  )
  .handler(async ({ data }) => {
    const { workspace, ...body } = data;
    const result = await api(getRequest(), `/v1/workspaces/${workspace}/deployments`, {
      ...body,
      product: "customer-identity",
    });
    return {
      ok: result.status === 202,
      error:
        result.status === 409
          ? "This request changed after submission. Start a new request."
          : result.status === 429
            ? "No server slot is available. Ask the operator to review capacity."
            : "The server could not be created. Please try again.",
    };
  });
export const deploymentCommand = createServerFn({ method: "POST" })
  .validator(
    z.object({
      workspace,
      id: z.string().uuid(),
      command: z.enum(["start", "stop", "retry", "retire"]),
      expected_revision: z.number().int().positive(),
    }),
  )
  .handler(async ({ data }) => {
    const result = await api(
      getRequest(),
      `/v1/workspaces/${data.workspace}/deployments/${data.id}/${data.command}`,
      {
        expected_revision: data.expected_revision,
        confirm_retained_retirement: data.command === "retire",
      },
    );
    return {
      ok: result.status === 204,
      error:
        result.status === 409
          ? "The deployment changed. Refresh and review its current state."
          : "This action could not be completed. Check your current role and try again.",
    };
  });
export const createTeam = createServerFn({ method: "POST" })
  .validator(z.object({ name: z.string().trim().min(1).max(120) }))
  .handler(async ({ data }) => {
    const result = await api(getRequest(), "/v1/workspaces", data);
    return {
      ok: result.status === 200,
      id: result.status === 200 ? (result.value.id as string) : null,
    };
  });
export type Member = components["schemas"]["Member"];
export type Invitation = components["schemas"]["Invitation"];
export const getSettings = createServerFn({ method: "GET" })
  .validator(z.object({ workspace, after: z.string().uuid().optional() }))
  .handler(async ({ data }) => {
    const current = await loadWorkspace(getRequest(), data.workspace);
    const result = await api(
      getRequest(),
      `/v1/workspaces/${data.workspace}/settings${data.after ? `?after=${data.after}` : ""}`,
    );
    if (result.status !== 200) throw new Error("Settings unavailable");
    return {
      workspace: current,
      members: result.value.members as Member[],
      nextMemberCursor: result.value.next_member_cursor as string | null,
      invitations: result.value.invitations as Invitation[],
    };
  });
const roles = z.enum(["owner", "admin", "developer", "business_analyst", "viewer"]);
export const inviteMember = createServerFn({ method: "POST" })
  .validator(
    z.object({
      workspace,
      email: z.string().email().max(320),
      role: roles,
      expected_revision: z.number().int().positive(),
    }),
  )
  .handler(async ({ data }) => {
    const { workspace, ...body } = data;
    const result = await api(getRequest(), `/v1/workspaces/${workspace}/invitations`, body);
    return { ok: result.status === 200 };
  });
export const changeMember = createServerFn({ method: "POST" })
  .validator(
    z.object({
      workspace,
      id: z.string().uuid(),
      role: roles.nullable(),
      expected_revision: z.number().int().positive(),
    }),
  )
  .handler(async ({ data }) => {
    const result = await api(getRequest(), `/v1/workspaces/${data.workspace}/members/${data.id}`, {
      role: data.role,
      expected_revision: data.expected_revision,
    });
    return { ok: result.status === 204 };
  });
export const revokeInvitation = createServerFn({ method: "POST" })
  .validator(
    z.object({ workspace, id: z.string().uuid(), expected_revision: z.number().int().positive() }),
  )
  .handler(async ({ data }) => {
    const result = await api(
      getRequest(),
      `/v1/workspaces/${data.workspace}/invitations/${data.id}/revoke`,
      { expected_revision: data.expected_revision },
    );
    return { ok: result.status === 204 };
  });
export const renameWorkspace = createServerFn({ method: "POST" })
  .validator(
    z.object({
      workspace,
      name: z.string().trim().min(1).max(120),
      expected_revision: z.number().int().positive(),
    }),
  )
  .handler(async ({ data }) => {
    const { workspace, ...body } = data;
    const result = await api(getRequest(), `/v1/workspaces/${workspace}/settings`, body);
    return { ok: result.status === 204 };
  });
export type AuditEvent = components["schemas"]["AuditEvent"];
export const getReports = createServerFn({ method: "GET" })
  .validator(z.object({ workspace, after: z.string().uuid().optional() }))
  .handler(async ({ data }) => {
    const result = await api(
      getRequest(),
      `/v1/workspaces/${data.workspace}/reports${data.after ? `?after=${data.after}` : ""}`,
    );
    if (result.status !== 200) throw new Error("Reports unavailable");
    return {
      workspace: await loadWorkspace(getRequest(), data.workspace),
      items: result.value.items as AuditEvent[],
      nextCursor: result.value.next_cursor as string | null,
    };
  });
import { appearance } from "./platform.server";
export const getAppearance = createServerFn({ method: "GET" }).handler(() =>
  appearance(getRequest()),
);

async function loadWorkspace(request: Request, id: string): Promise<Workspace> {
  const result = await api(request, `/v1/workspaces/${id}`);
  if (result.status !== 200) throw new Error("Workspace unavailable");
  return result.value as Workspace;
}

export const getDeploymentConfiguration = createServerFn({ method: "GET" })
  .validator(z.object({ workspace, id: z.string().uuid() }))
  .handler(async ({ data }) => {
    const current = await loadWorkspace(getRequest(), data.workspace);
    const result = await api(
      getRequest(),
      `/v1/workspaces/${data.workspace}/deployments/${data.id}`,
    );
    if (result.status !== 200) throw new Error("Configuration unavailable");
    return {
      workspace: current,
      configuration: result.value as components["schemas"]["Configuration"],
    };
  });

export const getLandingSession = createServerFn({ method: "GET" }).handler(() =>
  landingSession(getRequest()),
);
