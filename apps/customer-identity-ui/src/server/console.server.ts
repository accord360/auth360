import { randomUUID } from "node:crypto";
import { browser } from "./hosted.server";
import {
  operations,
  operation,
  matchPath,
  fillPath,
  uiPath,
  bodySchema,
  type Operation,
} from "../lib/operations";
import { readConfig, type Config } from "./config/config.server";
import { dispatch } from "./api/dispatch.generated";
import { ApiError, requireData } from "./api/client.server";
import { allowed, context } from "./security/context.server";
import { sameSecret } from "./security/cookies.server";
export type Json = string | number | boolean | null | Json[] | { [key: string]: Json };
export interface Action {
  id: string;
  label: string;
  params: Record<string, string>;
  defaults: Record<string, Json>;
  native: boolean;
}
export interface Page {
  title: string;
  path: string;
  directory?: string;
  admin: boolean;
  data: Json;
  actions: Action[];
  navigation: { label: string; href: string }[];
  csrf: string;
  identity: string;
  browserCsrf: string;
  providers: { id: string; name: string }[];
  filters: string[];
  query: Record<string, string>;
}
export function actionLabel(op: Operation): string {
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
  const permitted = (candidate: Operation) => {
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
    const concrete = fillAvailable(candidate.path, params);
    const base = fillAvailable(op.path, params);
    if (
      !(
        concrete === base ||
        (concrete.startsWith(base + "/") &&
          !concrete.slice(base.length + 1).includes("/") &&
          !concrete.includes("{"))
      )
    )
      continue;
    if (!permitted(candidate)) continue;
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
      label: actionLabel(candidate),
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
      const base = fillAvailable(op.path, params);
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
        const concrete = fillAvailable(candidate.path, bound);
        if (
          !concrete.startsWith(base + "/") ||
          concrete.slice(base.length + 1).split("/").length > 2
        )
          continue;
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
  if (admin && directory)
    for (const [part, label] of [
      ["users", "Customers"],
      ["organizations", "Organizations"],
      ["groups", "Groups"],
      ["resource-servers", "Resources"],
      ["roles", "Roles"],
      ["clients", "Clients"],
      ["identity-providers", "Providers"],
      ["signing-keys", "Signing keys"],
      ["audit-events", "Audit"],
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
  return {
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
    query,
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
): Promise<void> {
  const op = operation(input.id);
  if (op.method === "GET" || op.native) throw new ApiError(403);
  // UUID validation precedes any API path construction; caller cannot supply URLs.
  fillPath(op.path, input.params);
  const config: Config = readConfig(),
    ctx = await context(request, config, op, input.params);
  if (!sameSecret(input.csrf, ctx.current.csrf)) throw new ApiError(403);
  requireData(
    await dispatch(
      config,
      ctx.current.token,
      op.id,
      input.params,
      bodySchema(op).parse(input.body),
    ),
  );
}
