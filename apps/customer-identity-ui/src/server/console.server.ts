import { readinessEvidence } from "./readiness-guidance";
import { workflows, actionNames } from "@auth360/customer-identity-console/workflows";
import { randomUUID } from "node:crypto";
import { browser } from "./hosted.server";
import {
  operations,
  operation,
  matchPath,
  fillPath,
  uiPath,
  bodySchema,
  uuid,
  type Operation,
} from "../lib/operations";
import { readConfig, type Config } from "./config/config.server";
import { dispatch } from "./api/dispatch.generated";
import { api, ApiError, requireData } from "./api/client.server";
import { allowed, context } from "./security/context.server";
import { cookie, sameSecret } from "./security/cookies.server";
import type { Action, Page, Json } from "@auth360/customer-identity-console/models";
export type { Action, Page, Json } from "@auth360/customer-identity-console/models";
export function actionLabel(op: Operation): string {
  if (actionNames[op.id]) return actionNames[op.id];
  const labels: Record<string, string> = {
    admin_password: "Change password",
    customer_password: "Change password",
    admin_logout: "Sign out",
    customer_logout: "Sign out",
    admin_client_secret: "Rotate client secret",
    provider_secret: "Replace provider secret",
    signing_stage: "Stage signing key",
    admin_group_add_member: "Add member",
    admin_role_users_add: "Assign role",
    admin_role_groups_add: "Assign role",
    admin_assignment_users_add: "Assign customer",
    admin_assignment_groups_add: "Assign group",
  };
  if (labels[op.id]) return labels[op.id];
  const tail = op.path.split("/").at(-1)!;
  if (op.method === "DELETE") return "Remove";
  if (op.method === "PATCH" || op.method === "PUT") return "Save changes";
  if (op.id.includes("invite")) return "Send invitation";
  if (op.id.includes("create") || op.id === "create") return "Create";
  return tail.replaceAll("-", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function safe(value: unknown): Json {
  if (Array.isArray(value)) return value.map(safe);
  if (value && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value)
        .filter(
          ([key]) =>
            ![
              "access_token",
              "client_secret",
              "password_hash",
              "token",
              "browser_proof",
              "authorization_url",
            ].includes(key),
        )
        .map(([key, v]) => [key, safe(v)]),
    );
  return (value ?? null) as Json;
}
export async function loadPage(
  request: Request,
  path: string,
  cursor?: string,
  filters: Record<string, string> = {},
): Promise<Page> {
  const config = readConfig();
  const preference = cookie(request, "customer_ui_theme") ?? "light.emerald";
  const [mode, palette] = (
    /^(light|dark)\.(emerald|indigo|amber|slate)$/.test(preference) ? preference : "light.emerald"
  ).split(".");
  const found = operations
    .filter((o) => o.method === "GET" && !o.native)
    .map((o) => ({ op: o, params: matchPath(uiPath(o.path), path) }))
    .find((v) => v.params);
  if (!found?.params) throw new ApiError(404);
  const { op, params } = found;
  const segment = op.path.split("/").at(-2);
  const aliases: Record<string, string> = {
    users: "user_id",
    groups: "group_id",
    clients: "client_id",
    roles: "role_id",
    "resource-servers": "resource_server_id",
    "identity-providers": "provider_id",
    organizations: "organization_id",
    "signing-keys": "key_id",
    administrators: "administrator_id",
  };
  if (params.id && segment && aliases[segment]) params[aliases[segment]] = params.id;
  const ctx = await context(request, config, op, params);
  const query: Record<string, string> = {};
  for (const key of op.query) {
    if (key === "limit") query.limit = "25";
    else if (key === "cursor" && cursor) query.cursor = cursor;
    else if (filters[key]) query[key] = filters[key];
  }
  const data =
    op.query.includes("client_id") && !query.client_id
      ? { message: "Choose a client to preview effective access." }
      : requireData(await dispatch(config, ctx.current.token, op.id, params, undefined, query));
  const admin = op.path.startsWith("/v1/admin/"),
    directory = params.identity_directory_id;
  const obj = (data && typeof data === "object" ? data : {}) as Record<string, unknown>;
  let organizationRole: string | undefined;
  if (!admin && params.organization_id)
    organizationRole = (
      requireData(await dispatch(config, ctx.current.token, "organization_role", params)) as {
        role: string;
      }
    ).role;
  let directoryName: string | undefined;
  let allowOrganizationCreation = false;
  if (!admin && directory) {
    const options = requireData(
      await dispatch(config, undefined, "authentication_options", {
        identity_directory_id: directory,
      }),
    ) as { name: string; signup_policy: string; allow_organization_creation?: boolean };
    directoryName = options.name;
    allowOrganizationCreation = options.allow_organization_creation === true;
  }
  const permitted = (candidate: Operation) => {
    if (!admin && candidate.id === "organization_customer_create") return allowOrganizationCreation;
    if (ctx.authority) return allowed(candidate, ctx.authority, params);
    if (!organizationRole) return true;
    if (candidate.id.includes("invitations") && candidate.method === "GET")
      return organizationRole !== "member";
    if (candidate.method === "GET") return true;
    if (
      candidate.id.includes("invite") ||
      candidate.id.includes("resend") ||
      candidate.id.includes("member")
    )
      return organizationRole !== "member";
    return organizationRole === "owner";
  };
  const actions: Action[] = [];
  for (const candidate of operations) {
    if (
      candidate.method === "GET" ||
      candidate.path.includes("/auth/") ||
      candidate.path.includes("/interactions/")
    )
      continue;
    if (!workflows[op.id]?.actions.includes(candidate.id)) continue;
    if (!permitted(candidate)) continue;
    if (
      (obj.status === "active" && /reactivate|^enable$|_enable$/.test(candidate.id)) ||
      (obj.status === "disabled" && candidate.id.endsWith("disable")) ||
      (obj.status === "suspended" && candidate.id.endsWith("suspend"))
    )
      continue;
    const defaults: Record<string, Json> = {};
    for (const field of candidate.fields) {
      if (field.secret) continue;
      const value =
        field.name === "expected_revision"
          ? obj.revision
          : (obj[field.name] ??
            (obj.settings as Record<string, unknown> | undefined)?.[field.name]);
      if (value !== undefined) defaults[field.name] = safe(value);
    }
    actions.push({
      id: candidate.id,
      label:
        candidate.id === "provider_secret"
          ? obj.has_secret
            ? "Replace client secret"
            : "Add client secret"
          : actionLabel(candidate),
      params,
      defaults,
      native: candidate.native,
    });
  }
  if (op.id === "administrator_grants")
    actions.push({
      id: "administrator_set_grant",
      label: "Add grant",
      params: { ...params, grant_id: randomUUID() },
      defaults: { expected_revision: 0, deployment_owner: false, permissions: [] },
      native: false,
    });
  let providers: { id: string; name: string }[] = [];
  if (!admin && directory && op.id === "external_links")
    providers = (
      requireData(
        await dispatch(config, undefined, "authentication_options", {
          identity_directory_id: directory,
        }),
      ) as {
        providers: { id: string; name: string }[];
        filters: string[];
        query: Record<string, string>;
      }
    ).providers;
  if (!admin && directory && (op.id === "customer_profile" || op.id === "customer_security")) {
    const security = requireData(
      await dispatch(config, ctx.current.token, "customer_security", {
        identity_directory_id: directory,
      }),
    ) as { has_password: boolean };
    if (!security.has_password) {
      const index = actions.findIndex((a) => a.id === "customer_password");
      if (index >= 0) actions.splice(index, 1);
      actions.push({
        id: "external_enroll_password",
        label: "Create a password",
        params: { identity_directory_id: directory },
        defaults: {},
        native: true,
      });
    }
  }
  const projected = safe(data) as Record<string, Json>;
  if (Array.isArray(projected.items))
    projected.items = projected.items.map((raw) => {
      const row = raw as Record<string, Json>;
      const link = detailLink(path, row);
      if (link) row.__href = link;
      const rowActions: Action[] = [];
      for (const candidate of operations) {
        if (candidate.method === "GET" || candidate.path.includes("/auth/")) continue;
        const bound = { ...params };
        for (const key of candidate.params) {
          if (!bound[key]) {
            const value = row[key] ?? row.id;
            if (typeof value === "string") bound[key] = value;
          }
        }
        if (candidate.params.some((key) => !bound[key])) continue;
        if (!workflows[op.id]?.rowActions.includes(candidate.id)) continue;
        if (!permitted(candidate)) continue;
        const defaults: Record<string, Json> = {};
        for (const field of candidate.fields) {
          if (field.secret) continue;
          const value = field.name === "expected_revision" ? row.revision : row[field.name];
          if (value !== undefined) defaults[field.name] = value;
        }
        rowActions.push({
          id: candidate.id,
          label: actionLabel(candidate),
          params: bound,
          defaults,
          native: candidate.native,
        });
      }
      row.__actions = rowActions as unknown as Json;
      return row;
    });
  const navigation: { label: string; href: string }[] = [];
  const add = (label: string, href: string) => {
    if (!navigation.some((v) => v.href === href)) navigation.push({ label, href });
  };
  add("Account", admin ? "/admin/account" : `/identity-directories/${directory}/account`);
  if (admin) {
    add("Directories", "/admin/identity-directories");
    if (ctx.authority?.deployment_owner) add("Administrators", "/admin/administrators");
  } else add("Organizations", `/identity-directories/${directory}/organizations`);
  if (admin && directory) {
    const href = `/admin/identity-directories/${directory}`;
    const entry = operations.find((o) => o.method === "GET" && matchPath(uiPath(o.path), href));
    if (entry && ctx.authority && allowed(entry, ctx.authority, params)) add("Overview", href);
  }
  if (admin && directory)
    for (const [part, label] of [
      ["users", "Customers"],
      ["organizations", "Organizations"],
      ["groups", "Groups"],
      ["resource-servers", "Resources"],
      ["roles", "Roles"],
      ["scope-catalog", "Scope catalog"],
      ["clients", "Applications"],
      ["identity-providers", "Identity providers"],
      ["signing-keys", "Signing keys"],
      ["audit-events", "Audit log"],
      ["settings", "Directory settings"],
    ]) {
      const href = `/admin/identity-directories/${directory}/${part}`;
      const entry = operations.find((o) => o.method === "GET" && matchPath(uiPath(o.path), href));
      if (entry && ctx.authority && allowed(entry, ctx.authority, params)) add(label, href);
    }
  for (const candidate of operations.filter((o) => o.method === "GET" && !o.native)) {
    const concrete = fillAvailable(candidate.path, params),
      base = fillAvailable(op.path, params);
    if (
      concrete.startsWith(base + "/") &&
      !concrete.slice(base.length + 1).includes("/") &&
      !concrete.includes("{") &&
      permitted(candidate)
    )
      add(concrete.split("/").at(-1)!.replaceAll("-", " "), uiPath(concrete));
  }
  if (!admin && directory && params.organization_id) {
    for (const [id, label] of [
      ["organization_customer_members", "Members"],
      ["organization_customer_invitations", "Invitations"],
      ["organization_role", "Your role"],
    ]) {
      const candidate = operation(id);
      if (permitted(candidate)) add(label, uiPath(fillAvailable(candidate.path, params)));
    }
  }
  let directories: { id: string; name: string }[] = [];
  if (admin && directory) {
    const listing = await dispatch(config, ctx.current.token, "list", {}, undefined, {
      limit: "25",
    });
    if (listing.response.ok)
      directories = (
        (listing.data as unknown as { items: { id: string; name: string }[] }).items ?? []
      ).map(({ id, name }) => ({ id, name }));
    directoryName = directories.find((d) => d.id === directory)?.name;
    if (!directoryName && op.id === "read" && typeof obj.name === "string")
      directoryName = obj.name;
  }
  let overview: Page["overview"];
  if (admin && directory && op.id === "read") {
    overview = await Promise.all(
      [
        ["admin_client_list", "Applications", "clients"],
        ["provider_list", "Identity providers", "identity-providers"],
        ["signing_list", "Signing keys", "signing-keys"],
        ["audit_events", "Recent activity", "audit-events"],
      ].map(async ([id, label, part]) => {
        const href = `/admin/identity-directories/${directory}/${part}`;
        if (!permitted(operation(id))) return { label, href, state: "forbidden" as const };
        try {
          const value = requireData(
            await dispatch(config, ctx.current.token, id, params, undefined, { limit: "5" }),
          );
          return { label, href, state: "available" as const, data: safe(value) };
        } catch {
          return { label, href, state: "unavailable" as const };
        }
      }),
    );
  }
  let protocol: Page["protocol"];
  if (admin && directory && ["read", "admin_client_read"].includes(op.id)) {
    try {
      const result = await api(config).GET(
        "/directories/{identity_directory_id}/.well-known/openid-configuration",
        { params: { path: { identity_directory_id: directory } } },
      );
      if (result.response.ok && result.data)
        protocol = {
          state: "available",
          issuer: result.data.issuer,
          grants: result.data.grant_types_supported,
          tokenEndpoint: result.data.token_endpoint ?? undefined,
          authorizationEndpoint: result.data.authorization_endpoint ?? undefined,
        };
      else protocol = { state: "unavailable", grants: [] };
    } catch {
      protocol = { state: "unavailable", grants: [] };
    }
  }
  if (protocol && admin && directory) {
    protocol.checks = await Promise.all(
      (
        [
          ["keys", "Signing keys", "signing_list", "signing-keys"],
          ["applications", "Applications", "admin_client_list", "clients"],
        ] as const
      ).map(async ([kind, title, id, part]) => {
        const candidate = operation(id);
        if (!permitted(candidate))
          return {
            title,
            message:
              "You do not have permission to inspect this setup. Ask a directory administrator to review it.",
          };
        const href = `/admin/identity-directories/${directory}/${part}`;
        try {
          const value = requireData(
            await dispatch(
              config,
              ctx.current.token,
              id,
              { identity_directory_id: directory },
              undefined,
              { limit: "25" },
            ),
          ) as { items: Record<string, unknown>[]; next_cursor?: string };
          return {
            title,
            href,
            message: readinessEvidence(kind, value.items, Boolean(value.next_cursor)),
          };
        } catch {
          return {
            title,
            href,
            message:
              "This check is unavailable. Reload to retry; missing configuration has not been confirmed.",
          };
        }
      }),
    );
  }
  return {
    ...(protocol ? { protocol } : {}),
    ...(op.id === "provider_read"
      ? {
          providerCallbackUrl: `${config.origin}/v1/identity-directories/${params.identity_directory_id}/auth/external/${params.provider_id}/callback`,
        }
      : {}),
    appearance: { mode, palette } as NonNullable<Page["appearance"]>,
    operationId: op.id,
    directories,
    directoryName,
    ...(overview ? { overview } : {}),
    title: (typeof obj.name === "string"
      ? obj.name
      : typeof obj.display_name === "string"
        ? obj.display_name
        : (path.split("/").at(-1) ?? "Overview")
    ).replaceAll("-", " "),
    path,
    directory,
    admin,
    data: projected,
    actions,
    navigation,
    csrf: ctx.current.csrf,
    identity: ctx.current.csrf,
    browserCsrf: browser(request, config).id,
    providers,
    filters: op.query.filter((key) => !["cursor", "limit"].includes(key)),
    query: {
      ...query,
      ...(filters.action && actions.some((a) => a.id === filters.action)
        ? { action: filters.action }
        : {}),
    },
  };
}
function fillAvailable(template: string, params: Record<string, string>) {
  return template.replace(/\{([^}]+)\}/g, (whole, key) => params[key] ?? whole);
}
export function detailLink(path: string, row: Record<string, unknown>): string | undefined {
  const id = row.id ?? row.user_id;
  if (typeof id !== "string") return;
  const next = `${path}/${id}`;
  return operations.some((o) => o.method === "GET" && !o.native && matchPath(uiPath(o.path), next))
    ? next
    : undefined;
}
export async function mutate(
  request: Request,
  input: { id: string; params: Record<string, string>; body: unknown; csrf: string },
): Promise<{ createdProviderId?: string }> {
  const op = operation(input.id);
  if (op.method === "GET" || op.native) throw new ApiError(403);
  // UUID validation precedes any API path construction; caller cannot supply URLs.
  fillPath(op.path, input.params);
  const config: Config = readConfig(),
    ctx = await context(request, config, op, input.params);
  if (!sameSecret(input.csrf, ctx.current.csrf)) throw new ApiError(403);
  const result = requireData(
    await dispatch(
      config,
      ctx.current.token,
      op.id,
      input.params,
      bodySchema(op).parse(input.body),
    ),
  );
  return op.id === "provider_create"
    ? { createdProviderId: uuid.parse((result as { id: string }).id) }
    : {};
}
