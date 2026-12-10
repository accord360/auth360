import { messageRef, localized, msg } from "@auth360/ui-localization";
import { integrationRelationships } from "./integration-relationships";
import { readAppearance } from "@auth360/identity-core-ui/lib/theme";
import type { components } from "@auth360/customer-identity-api-client";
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
function directoryActionAllowed(id: string, status: unknown): boolean {
  if (status === "retired") return false;
  if (id === "enable") return status === "disabled";
  if (id === "disable") return status === "active";
  return status === "active" || status === "disabled";
}
export function actionLabel(op: Operation): string {
  if (actionNames[op.id]) return actionNames[op.id];
  const labels: Record<string, string> = localized({
    admin_password: messageRef("changePassword"),
    customer_password: messageRef("changePassword"),
    admin_logout: messageRef("signOut"),
    customer_logout: messageRef("signOut"),
    admin_client_secret: messageRef("rotateClientSecret"),
    provider_secret: messageRef("replaceProviderSecret"),
    signing_stage: messageRef("stageSigningKey"),
    admin_group_add_member: messageRef("addMember"),
    admin_role_users_add: messageRef("assignRole"),
    admin_role_groups_add: messageRef("assignRole"),
    admin_assignment_users_add: messageRef("assignCustomer"),
    admin_assignment_groups_add: messageRef("assignGroup"),
  });
  if (labels[op.id]) return labels[op.id];
  const tail = op.path.split("/").at(-1)!;
  if (op.method === "DELETE") return msg("remove");
  if (op.method === "PATCH" || op.method === "PUT") return msg("saveChanges");
  if (op.id.includes("invite")) return msg("sendInvitation");
  if (op.id.includes("create") || op.id === "create") return msg("create");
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
  const providerRoute = path.match(
    /^(\/admin\/identity-directories\/[0-9a-f-]{36}\/connectors)\/providers\/(salesforce|google_gmail|google_calendar|oauth2)$/,
  );
  const connectedAppRoute = path.match(
    /^(\/admin\/identity-directories\/[0-9a-f-]{36}\/connectors)\/apps\/([0-9a-f-]{36})$/,
  );
  const resourcePath = connectedAppRoute?.[1] ?? providerRoute?.[1] ?? path;
  const config = readConfig();
  const { mode, palette } = readAppearance((name) => cookie(request, name));
  const found = operations
    .filter((o) => o.method === "GET" && !o.native)
    .map((o) => ({ op: o, params: matchPath(uiPath(o.path), resourcePath) }))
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
    agents: "agent_id",
    connectors: "connector_id",
    connections: "connection_id",
    "agent-grants": "grant_id",
    organizations: "organization_id",
    "signing-keys": "key_id",
    administrators: "administrator_id",
  };
  if (params.id && segment && aliases[segment]) params[aliases[segment]] = params.id;
  const ctx = await context(request, config, op, params);
  const query: Record<string, string> = {};
  for (const key of op.query) {
    if (op.id === "authentication_methods" && key === "client_id") continue;
    if (op.id === "connector_list" && key === "q" && !providerRoute && !connectedAppRoute) continue;
    if (key === "limit") query.limit = "25";
    else if (key === "cursor" && cursor) query.cursor = cursor;
    else if (filters[key]) query[key] = filters[key];
  }
  if (providerRoute) query.kind = providerRoute[2];
  if (connectedAppRoute) query.connected_app_id = connectedAppRoute[2];
  const data =
    op.id !== "authentication_methods" &&
    op.query.includes("client_id") &&
    !query.client_id &&
    !op.id.startsWith("delegation_")
      ? { message: msg("chooseClientToPreviewEffectiveAccess") }
      : requireData(await dispatch(config, ctx.current.token, op.id, params, undefined, query));
  const admin = op.path.startsWith("/v1/admin/"),
    directory = params.identity_directory_id;
  const obj = (data && typeof data === "object" ? data : {}) as Record<string, unknown>;
  const connectedApps = (Array.isArray(obj.connected_apps) ? obj.connected_apps : []) as {
    id: string;
    kind: string;
    name: string;
  }[];
  const connectedApp =
    connectedAppRoute || providerRoute
      ? connectedApps.find((app) =>
          connectedAppRoute ? app.id === connectedAppRoute[2] : app.kind === providerRoute![2],
        )
      : undefined;
  if ((connectedAppRoute || providerRoute) && !connectedApp) throw new ApiError(404);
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
  let deletion: components["schemas"]["DeletionView"] | undefined;
  if (["agent_read", "connector_read"].includes(op.id)) {
    const preview = await dispatch(
      config,
      ctx.current.token,
      op.id === "agent_read" ? "agent_deletion_preview" : "connector_deletion_preview",
      params,
    );
    if (preview.response.ok)
      deletion = preview.data as unknown as components["schemas"]["DeletionView"];
  }
  const profile = await dispatch(
    config,
    ctx.current.token,
    admin ? "admin_profile" : "customer_profile",
    params,
  );
  const accountName =
    profile.response.ok &&
    typeof (profile.data as unknown as { display_name?: unknown })?.display_name === "string"
      ? (profile.data as unknown as { display_name: string }).display_name
      : admin
        ? msg("administrator")
        : msg("myAccount");
  const actions: Action[] = [];
  for (const candidate of operations) {
    if (
      candidate.method === "GET" ||
      candidate.path.includes("/auth/") ||
      candidate.path.includes("/interactions/")
    )
      continue;
    if (!workflows[op.id]?.actions.includes(candidate.id)) continue;
    if (op.id === "authentication_methods" && candidate.id === "passkey_policy_apply") continue;
    if (!permitted(candidate)) continue;
    if (op.id === "read" && !directoryActionAllowed(candidate.id, obj.status)) continue;
    if (deletion?.retired === true) continue;
    if (candidate.id.endsWith("_disable") && obj.enabled === false) continue;
    if (["agent_delete", "connector_delete"].includes(candidate.id) && !deletion) continue;
    if (
      (obj.status === "active" && /reactivate|^enable$|_enable$/.test(candidate.id)) ||
      (obj.status === "disabled" && candidate.id.endsWith("disable")) ||
      (obj.status === "suspended" && candidate.id.endsWith("suspend"))
    )
      continue;
    const defaults: Record<string, Json> = {};
    if (op.id === "authentication_methods" && candidate.id === "passkey_policy_preview") {
      defaults.allow_passwords = obj.passwords_allowed === true;
      defaults.allow_passkeys = obj.passkeys_allowed === true;
      defaults.require_passkey = obj.passkey_required === true;
    }
    for (const field of candidate.fields) {
      if (field.secret) continue;
      const value =
        field.name === "expected_revision"
          ? obj.revision
          : (obj[field.name] ??
            (obj.settings as Record<string, unknown> | undefined)?.[field.name]);
      if (value !== undefined) defaults[field.name] = safe(value);
    }
    const deleting = ["agent_delete", "connector_delete"].includes(candidate.id);
    if (deleting && deletion) {
      defaults.expected_revision = deletion.revision;
      defaults.snapshot = deletion.snapshot;
    }
    actions.push({
      ...(deleting && deletion
        ? {
            impact: msg("confirmPermanentAgentDeletion", {
              v0: deletion.name,
              v1: deletion.agents,
              v2: deletion.connections,
              v3: deletion.grants,
              v4: deletion.owns_dependency
                ? "Its generated client or resource scopes will also be retired."
                : "Its existing shared or legacy client/resource will be preserved.",
              v5:
                candidate.id === "connector_delete"
                  ? "Local access stops immediately. Provider cleanup may remain pending for up to 24 hours or require removal at the provider. Other services remain connected."
                  : "Customer provider connections remain available to other agents.",
            }),
          }
        : {}),
      ...(candidate.id === "retire"
        ? {
            impact: msg("confirmPermanentDirectoryRetirement", {
              v0: typeof obj.name === "string" ? obj.name : "this directory",
            }),
          }
        : {}),
      id: candidate.id,
      label:
        candidate.id === "provider_secret"
          ? obj.has_secret
            ? msg("replaceClientSecret")
            : msg("addClientSecret")
          : actionLabel(candidate),
      params,
      defaults,
      native: candidate.native || candidate.id === "agent_create",
    });
  }
  if (admin && directory && actions.some((action) => action.id.startsWith("agent_"))) {
    const choices = requireData(
      await dispatch(config, ctx.current.token, "agent_options", {
        identity_directory_id: directory,
      }),
    ) as {
      clients: { id: string; name: string }[];
      connectors: { connector_id: string; name: string; scopes: string[] }[];
    };
    for (const action of actions.filter((action) => action.id.startsWith("agent_"))) {
      action.choices = {
        client_id: choices.clients,
        connector_id: choices.connectors.map((item) => ({
          id: item.connector_id,
          name: item.name,
        })),
      };
      for (const [key, values] of Object.entries(action.choices)) {
        const current = action.defaults[key];
        if (typeof current === "string" && !values.some((value) => value.id === current))
          action.choices[key] = [
            ...values,
            { id: current, name: msg("currentMappingNoLongerEligible") },
          ];
      }
    }
  }
  if (op.id === "administrator_grants")
    actions.push({
      id: "administrator_set_grant",
      label: msg("addGrant"),
      params: { ...params, grant_id: randomUUID() },
      defaults: { expected_revision: 0, deployment_owner: false, permissions: [] },
      native: false,
    });
  let connectionOptions: { id: string; name: string }[] | undefined;
  if (!admin && directory && ["connection_list", "connection_read"].includes(op.id)) {
    connectionOptions = (
      requireData(
        await dispatch(config, ctx.current.token, "connection_options", {
          identity_directory_id: directory,
        }),
      ) as { items: { id: string; name: string }[] }
    ).items;
  }
  const connectionReason = new URL(request.url).searchParams.get("connection_error");
  const connectionError = connectionReason
    ? (
        {
          cancelled: msg("providerConnectionWasCancelledNoAgentAccessWas"),
          invalid: msg("connectionRequestExpiredOrBelongsToAnotherBrowser"),
          changed: msg("connectionChangedOrAccountIsAlreadyConnectedReload"),
          unavailable: msg("connectionCouldNotBeCompletedCheckYourConnections"),
        } as Record<string, string>
      )[connectionReason]
    : undefined;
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
        label: msg("createPassword"),
        params: { identity_directory_id: directory },
        defaults: {},
        native: true,
      });
    }
  }
  const projected = safe(data) as Record<string, Json>;
  if (["delegation_history", "delegation_audit_history"].includes(op.id)) {
    const choices = requireData(
      await dispatch(config, ctx.current.token, op.id, params, undefined, { limit: "100" }),
    );
    projected.filter_options = (safe(choices) as Record<string, Json>).items ?? [];
  }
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
        if (deletion?.retired === true) continue;
        if (candidate.id.endsWith("_disable") && obj.enabled === false) continue;
        if (["agent_delete", "connector_delete"].includes(candidate.id) && !deletion) continue;
        if (candidate.id === "agent_binding_remove" && row.enabled === false) continue;
        const defaults: Record<string, Json> = {};
        if (op.id === "authentication_methods" && candidate.id === "passkey_policy_preview") {
          defaults.allow_passwords = obj.passwords_allowed === true;
          defaults.allow_passkeys = obj.passkeys_allowed === true;
          defaults.require_passkey = obj.passkey_required === true;
        }
        for (const field of candidate.fields) {
          if (field.secret) continue;
          const value = field.name === "expected_revision" ? row.revision : row[field.name];
          if (value !== undefined) defaults[field.name] = value;
        }
        rowActions.push({
          id: candidate.id,
          label:
            candidate.id === "agent_binding_create"
              ? msg("editServiceApproval")
              : actionLabel(candidate),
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
  if (admin && op.id === "agent_read") add(msg("connectedServices"), path + "/bindings");
  add(msg("account"), admin ? "/admin/account" : `/identity-directories/${directory}/account`);
  if (admin) {
    add(msg("directories"), "/admin/identity-directories");
    if (ctx.authority?.deployment_owner) add(msg("administrators"), "/admin/administrators");
  } else add(msg("organizations"), `/identity-directories/${directory}/organizations`);
  if (admin && directory) {
    const href = `/admin/identity-directories/${directory}`;
    const entry = operations.find((o) => o.method === "GET" && matchPath(uiPath(o.path), href));
    if (entry && ctx.authority && allowed(entry, ctx.authority, params)) add(msg("overview"), href);
  }
  if (admin && directory)
    for (const [part, label] of [
      ["users", msg("customers")],
      ["organizations", msg("organizations")],
      ["groups", msg("groups")],
      ["resource-servers", msg("resources")],
      ["roles", msg("roles")],
      ["scope-catalog", msg("scopeCatalog")],
      ["clients", msg("applications")],
      ["identity-providers", msg("identityProviders")],
      ["authentication-methods", msg("authenticationMethods")],
      ["connectors", msg("connectedApps")],
      ["agents", msg("agents")],
      ["signing-keys", msg("signingKeys")],
      ["audit-events", msg("auditLog")],
      ["access-history", msg("accessHistory")],
      ["settings", msg("directorySettings")],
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
      ["organization_customer_members", msg("members")],
      ["organization_customer_invitations", msg("invitations")],
      ["organization_role", msg("yourRole")],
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
        ["admin_client_list", msg("applications"), "clients"],
        ["provider_list", msg("identityProviders"), "identity-providers"],
        ["signing_list", msg("signingKeys"), "signing-keys"],
        ["audit_events", msg("recentActivity"), "audit-events"],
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
          ["keys", msg("signingKeys"), "signing_list", "signing-keys"],
          ["applications", msg("applications"), "admin_client_list", "clients"],
        ] as const
      ).map(async ([kind, title, id, part]) => {
        const candidate = operation(id);
        if (!permitted(candidate))
          return {
            title,
            message: msg("youDoNotHavePermissionToInspectSetup"),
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
            message: msg("checkIsUnavailableReloadToRetryMissingConfiguration"),
          };
        }
      }),
    );
  }
  const integrations =
    admin &&
    directory &&
    ["admin_client_read", "agent_read", "connector_read", "connector_list"].includes(op.id)
      ? await integrationRelationships(
          op.id,
          String(obj.id),
          permitted(operation("agent_list")),
          async (id, extra = {}) =>
            requireData(
              await dispatch(
                config,
                ctx.current.token,
                id,
                { identity_directory_id: directory, ...extra },
                undefined,
                { limit: "100" },
              ),
            ),
        )
      : undefined;
  let applicationAuthentication: Page["applicationAuthentication"];
  if (op.id === "admin_client_read" && obj.authorization_code === true && obj.retired !== true) {
    try {
      const policy = requireData(
        await dispatch(
          config,
          ctx.current.token,
          "authentication_methods",
          { identity_directory_id: directory },
          undefined,
          { client_id: String(obj.id) },
        ),
      ) as { passkey_required: boolean; passkeys_allowed: boolean; revision: number };
      applicationAuthentication = {
        state: "available",
        required: policy.passkey_required,
        directoryAllows: policy.passkeys_allowed,
        revision: policy.revision,
        canEdit: permitted(operation("admin_client_update")),
      };
    } catch {
      applicationAuthentication = { state: "unavailable" };
    }
  }
  return {
    ...(applicationAuthentication ? { applicationAuthentication } : {}),
    ...(connectedApp
      ? { selectedProvider: connectedApp.kind, connectedAppId: connectedApp.id }
      : {}),
    ...(integrations ? { integrations } : {}),
    ...(protocol ? { protocol } : {}),
    ...(op.id === "provider_read"
      ? {
          providerCallbackUrl: `${config.origin}${config.basePath ?? ""}/v1/identity-directories/${params.identity_directory_id}/auth/external/${params.provider_id}/callback`,
        }
      : {}),
    appearance: { mode, palette } as NonNullable<Page["appearance"]>,
    accountName,
    operationId: op.id,
    directories,
    directoryName,
    ...(overview ? { overview } : {}),
    title: (connectedApp
      ? connectedApp.name + " configurations"
      : op.id === "connector_read" &&
          typeof obj.kind === "string" &&
          (
            {
              salesforce: msg("salesforce"),
              google_gmail: msg("gmail"),
              google_calendar: msg("googleCalendar"),
            } as Record<string, string>
          )[obj.kind]
        ? (
            {
              salesforce: msg("salesforce"),
              google_gmail: msg("gmail"),
              google_calendar: msg("googleCalendar"),
            } as Record<string, string>
          )[obj.kind]
        : typeof obj.name === "string"
          ? obj.name
          : typeof obj.display_name === "string"
            ? obj.display_name
            : (path.split("/").at(-1) ?? msg("overview"))
    ).replaceAll("-", " "),
    path,
    directory,
    admin,
    data:
      deletion?.retired === true
        ? ({
            ...obj,
            retired: true,
            cleanup_pending: deletion.cleanup_pending,
            cleanup_unconfirmed: deletion.cleanup_unconfirmed,
            cleanup_unsupported: deletion.cleanup_unsupported,
          } as Json)
        : projected,
    actions,
    navigation,
    csrf: ctx.current.csrf,
    identity: ctx.current.csrf,
    browserCsrf: browser(request, config).id,
    connectionOptions,
    connectionError,
    providers,
    filters:
      op.id === "authentication_methods"
        ? []
        : op.query.filter((key) => !["cursor", "limit"].includes(key)),
    query: {
      ...query,
      ...(op.id === "authentication_methods"
        ? Object.fromEntries(
            ["allow_passwords", "allow_passkeys", "require_passkey"]
              .filter((key) => ["true", "false"].includes(filters[key]))
              .map((key) => [key, filters[key]]),
          )
        : {}),
      ...(op.id === "connector_list" &&
      !providerRoute &&
      !connectedAppRoute &&
      filters.provider_search
        ? { provider_search: filters.provider_search }
        : {}),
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
