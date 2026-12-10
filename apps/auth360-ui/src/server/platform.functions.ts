import { msg } from "@auth360/ui-localization";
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
    if (response.status !== 200) throw new Error(msg("deploymentsUnavailable"));
    return {
      workspace: current,
      items: response.value.items as Deployment[],
      nextCursor: response.value.next_cursor as string | null,
      entitlements: await allowance(request, data.workspace),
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
      id: result.status === 202 ? (result.value.id as string) : null,
      uncertain: result.status >= 500,
      conflict: result.status === 409,
      forbidden: result.status === 403 || result.status === 404,
      error:
        result.status === 409
          ? msg("requestChangedAfterSubmissionStartNewRequest")
          : result.value.error === "entitlement_limit_reached"
            ? msg("sponsoringAccountHasReachedItsRetainedServerAllowance")
            : result.value.error === "policy_unavailable" ||
                result.value.error === "sponsorship_unresolved"
              ? msg("creationIsUnavailableUntilOperatorReviewsSponsoringAccount")
              : result.status === 429
                ? msg("infrastructureCapacityIsUnavailableAskOperatorToReview")
                : result.status === 403 || result.status === 404
                  ? msg("yourCurrentAccessCannotCreateServerReturnTo")
                  : result.status === 422
                    ? msg("reviewServerNameAndAdministratorEmailOnlyCustomer")
                    : msg("acceptanceCouldNotBeConfirmedResumeSameRequestTo"),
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
          ? msg("deploymentChangedRefreshAndReviewItsCurrentState")
          : msg("actionCouldNotBeCompletedCheckYourCurrent"),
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
    if (result.status !== 200) throw new Error(msg("settingsUnavailable"));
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
    if (result.status !== 200) throw new Error(msg("reportsUnavailable"));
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
  if (result.status !== 200) throw new Error(msg("workspaceUnavailable"));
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
    if (result.status !== 200) throw new Error(msg("configurationUnavailable"));
    return {
      workspace: current,
      configuration: result.value as components["schemas"]["Configuration"],
    };
  });

export const getLandingSession = createServerFn({ method: "GET" }).handler(() =>
  landingSession(getRequest()),
);

export type Entitlements = components["schemas"]["Summary"];
export type ProvisioningContext = components["schemas"]["ProvisioningContext"];
async function allowance(request: Request, workspace: string): Promise<Entitlements | null> {
  const result = await api(request, `/v1/workspaces/${workspace}/entitlements`);
  return result.status === 200 ? (result.value as Entitlements) : null;
}
export const getCreationContext = createServerFn({ method: "GET" })
  .validator(z.object({ workspace }))
  .handler(async ({ data }) => {
    const request = getRequest();
    const current = await loadWorkspace(request, data.workspace);
    const result = await api(request, `/v1/workspaces/${data.workspace}/provisioning-context`);
    const context =
      result.status === 200 && ["compose", "kubernetes"].includes(result.value.backend)
        ? (result.value as ProvisioningContext)
        : null;
    return { workspace: current, context, entitlements: await allowance(request, data.workspace) };
  });
