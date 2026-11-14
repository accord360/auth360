import { PolicyReview } from "../features/hosted/policy-review";
import { ManagementConsole } from "@auth360/customer-identity-console";
import { mountPage } from "../lib/mount-page";
import { publicPath } from "../lib/base-path";
import type { ReactNode } from "react";
import { AgentDelegationConsent } from "../features/hosted/agent-consent";
import { loadScopeCatalog, mergeScopeSelection } from "./scope-catalog.server";
import { ConsentAccount, ConsentPermissions } from "../features/hosted/consent";
import { AgentSetupForm, type AgentServiceChoice } from "../features/hosted/agent-setup";
import { connectorFields, connectorConfiguration } from "../features/hosted/connector-config";
import { ProviderSignInButton } from "@auth360/identity-core-ui";
import { externalSignInError } from "../features/hosted/external-error";
import { formText } from "../lib/operations";
import { api, ApiError, requireData, errorMessage } from "./api/client.server";
import { dispatch } from "./api/dispatch.generated";
import type { Config } from "./config/config.server";
import {
  assertSessionCapacity,
  cookie,
  nonce,
  seal,
  unseal,
  setCookie,
  sameSecret,
  session,
  sessionName,
} from "./security/cookies.server";
import { context } from "./security/context.server";
import { document, NativeForm, externalNavigation } from "../features/hosted/document";
import { operation, parseForm, uuid } from "../lib/operations";

async function policyDocument(
  request: Request,
  directory: string,
  title: string,
  content: ReactNode,
  client?: string,
): Promise<Response> {
  const { loadPage } = await import("./console.server");
  const page = mountPage(
    await loadPage(
      request,
      client
        ? `/admin/identity-directories/${directory}/clients/${client}`
        : `/admin/identity-directories/${directory}/authentication-methods`,
    ),
  );
  return document(
    title,
    <ManagementConsole
      readOnlyShell
      page={{
        ...page,
        title,
        operationId: "authentication_policy_review",
        actions: [],
        query: {},
        filters: [],
      }}
      content={content}
      operations={{}}
      submit={async () => ({ ok: false })}
      refresh={async () => {}}
      routes={{
        admin: publicPath("/admin"),
        customer: publicPath("/identity-directories"),
        native: publicPath("/native"),
      }}
    />,
    200,
    false,
    false,
    false,
    false,
    true,
  );
}

export function redirect(location: string): Response {
  return new Response(null, { status: 303, headers: { Location: location } });
}
export function browser(request: Request, config: Config): { id: string; header: string } {
  const existing = unseal<string>(config, "browser", cookie(request, "customer_ui_browser"));
  const id = existing ?? nonce();
  return {
    id,
    header: setCookie(config, "customer_ui_browser", seal(config, "browser", id, 3600), 3600),
  };
}
function publicOperation(id: string): boolean {
  return [
    "admin_login",
    "customer_login",
    "customer_signup",
    "customer_recovery_start",
    "customer_verification_resend",
    "administrator_recovery",
    "administrator_accept_invitation",
    "administrator_complete_recovery",
    "customer_activation",
    "customer_verification",
    "customer_accept_invitation",
    "customer_recovery_complete",
  ].includes(id);
}
export async function nativeRoute(request: Request, config: Config): Promise<Response | undefined> {
  const url = new URL(request.url),
    path = url.pathname;
  const entry = path.match(
    /^\/(admin|identity-directories\/([0-9a-f-]{36}))\/(login|signup|recovery|verification-resend|activation|verification|invitation|organization_invitation|administrator_invitation|administrator_recovery|rotate-password)$/,
  );
  if (entry) {
    const admin = entry[1] === "admin",
      directory = admin ? undefined : uuid.parse(entry[2]),
      kind = entry[3];
    if (
      admin &&
      [
        "signup",
        "activation",
        "verification",
        "invitation",
        "organization_invitation",
        "verification-resend",
      ].includes(kind)
    )
      throw new ApiError(404);
    const params: Record<string, string> = directory ? { identity_directory_id: directory } : {};
    const prefix = admin ? "admin" : "customer";
    const map: Record<string, string> = {
      login: `${prefix}_login`,
      signup: "customer_signup",
      recovery: admin ? "administrator_recovery" : "customer_recovery_start",
      "verification-resend": "customer_verification_resend",
      activation: "customer_activation",
      verification: "customer_verification",
      invitation: "customer_accept_invitation",
      organization_invitation: "organization_accept_invitation",
      administrator_invitation: "administrator_accept_invitation",
      administrator_recovery: "administrator_complete_recovery",
      "rotate-password": "admin_password",
    };
    let id = map[kind];
    const b = browser(request, config),
      purpose = `proof:${path}`,
      proofName = `customer_proof_${directory ?? "admin"}_${kind}`;
    if (request.method === "GET" && url.searchParams.has("token")) {
      const token = url.searchParams.get("token")!;
      if (token.length > 1024 || !token) throw new ApiError(400);
      const response = redirect(path);
      response.headers.append("Set-Cookie", b.header);
      response.headers.append(
        "Set-Cookie",
        setCookie(config, proofName, seal(config, purpose, { token, browser: b.id }, 900), 900),
      );
      return response;
    }
    const proof = unseal<{ token: string; browser: string }>(
      config,
      purpose,
      cookie(request, proofName),
    );
    const validProof = proof?.browser === b.id ? proof : undefined;
    if (kind === "recovery" && validProof)
      id = admin ? "administrator_complete_recovery" : "customer_recovery_complete";
    const op = operation(id);
    if (op.fields.some((f) => f.name === "token") && !validProof)
      return document(
        "Link unavailable",
        <p>This link has expired or is incomplete. Request a new link and try again.</p>,
        400,
      );
    let options:
      | {
          name: string;
          signup_policy: string;
          passwords_allowed: boolean;
          passkeys_allowed: boolean;
          passkey_required: boolean;
          providers: { id: string; name: string; kind: string }[];
        }
      | undefined;
    if (directory && ["login", "signup"].includes(kind))
      options = requireData(
        await dispatch(config, undefined, "authentication_options", params),
      ) as typeof options;
    if (kind === "signup" && options?.signup_policy !== "open")
      return document(
        "Signup unavailable",
        <a href={`/${entry[1]}/login`}>Return to sign in</a>,
        403,
      );
    if (kind === "organization_invitation" && !session(request, config, directory)) {
      const response = redirect(`/identity-directories/${directory}/login`);
      response.headers.append(
        "Set-Cookie",
        setCookie(
          config,
          `customer_return_${directory}`,
          seal(config, `customer_return_${directory}`, { path, browser: b.id }, 900),
          900,
        ),
      );
      return response;
    }
    if (request.method === "GET") {
      const connectionReturn =
        directory && kind === "login"
          ? unseal<{ path: string; browser: string }>(
              config,
              `customer_return_${directory}`,
              cookie(request, `customer_return_${directory}`),
            )
          : undefined;
      const response = document(
        kind === "login"
          ? admin
            ? "Administrator sign in"
            : `Sign in to ${options?.name ?? "your account"}`
          : kind === "signup"
            ? `Create your ${options?.name ?? "customer"} account`
            : kind.replaceAll("_", " ").replaceAll("-", " "),
        <>
          <p className="text-muted-foreground">
            {admin
              ? "Manage this customer identity deployment."
              : kind === "signup"
                ? options?.passwords_allowed === false
                  ? "Choose an available sign-in method to create your account."
                  : options?.providers.length
                    ? "Create an account with your email or use a sign-in provider below."
                    : "Create an account with your email address."
                : "Your account belongs to this identity directory."}
          </p>
          {connectionReturn?.browser === b.id &&
            connectionReturn.path === `/identity-directories/${directory}/account/connections` && (
              <p>
                Sign in again to connect your service. Then choose Connect from your connections
                page.
              </p>
            )}
          {kind === "login" &&
            !admin &&
            externalSignInError(url.searchParams.get("external_error"), options?.signup_policy)}
          {!(
            !admin &&
            ["login", "signup"].includes(kind) &&
            (options?.passwords_allowed === false || options?.passkey_required)
          ) && (
            <NativeForm
              op={op}
              action={path}
              csrf={b.id}
              hidden={validProof ? { token: "" } : {}}
              submit={kind === "signup" ? "Create account" : "Continue"}
              fieldCopy={
                kind === "signup"
                  ? {
                      display_name: {
                        label: "Display name",
                        description: "The name shown on your profile.",
                      },
                      identifier: {
                        label: "Email address",
                        description: "Use an email address you can access to verify your account.",
                      },
                      password: {
                        label: "Password",
                        description: "Choose a strong, unique password for this account.",
                      },
                    }
                  : undefined
              }
            />
          )}
          {kind === "invitation" && !admin && (
            <a href={`/identity-directories/${directory}/passkeys/invitation`}>
              Accept with a passkey instead of a password
            </a>
          )}
          {["login", "signup"].includes(kind) && (
            <nav className="grid gap-3">
              {options?.passkeys_allowed && (
                <a href={`/identity-directories/${directory}/passkeys/${kind}`}>
                  {kind === "signup" ? "Create account with a passkey" : "Sign in with a passkey"}
                </a>
              )}
              {options?.passkeys_allowed && kind === "login" && (
                <a href={`/identity-directories/${directory}/passkeys/recovery`}>
                  Lost all your passkeys? Recover with a saved code
                </a>
              )}
              {kind === "login" &&
                (admin || (options?.passwords_allowed !== false && !options?.passkey_required)) && (
                  <a href={`/${entry[1]}/recovery`}>Forgot password?</a>
                )}
              {kind === "signup" && (
                <a href={`/${entry[1]}/login`}>Already have an account? Sign in</a>
              )}
              {kind === "login" && options?.signup_policy === "open" && (
                <a href={`/${entry[1]}/signup`}>Create an account</a>
              )}
              {!options?.passkey_required &&
                options?.providers.map((p) => (
                  <form
                    key={p.id}
                    method="post"
                    action={`/identity-directories/${directory}/external/${p.id}/start`}
                  >
                    <input type="hidden" name="_csrf" value={b.id} />
                    <ProviderSignInButton kind={p.kind} name={p.name} />
                  </form>
                ))}
            </nav>
          )}
        </>,
      );
      response.headers.append("Set-Cookie", b.header);
      return response;
    }
    if (request.method !== "POST") throw new ApiError(405);
    const form = await request.formData();
    if (!sameSecret(formText(form, "_csrf"), b.id)) throw new ApiError(403);
    if (validProof) form.set("token", validProof.token);
    const body = parseForm(op, form);
    const current = publicOperation(id)
      ? undefined
      : (await context(request, config, op, params)).current;
    const result = requireData(await dispatch(config, current?.token, id, params, body)) as Record<
      string,
      unknown
    >;
    if (kind === "login") {
      assertSessionCapacity(request, directory);
      const seconds = Math.min(
        3600,
        Math.floor((Date.parse(String(result.expires_at)) - Date.now()) / 1000),
      );
      if (seconds <= 0 || typeof result.access_token !== "string") throw new ApiError(503);
      const pending = directory
        ? unseal<{ path: string; browser: string }>(
            config,
            `customer_return_${directory}`,
            cookie(request, `customer_return_${directory}`),
          )
        : undefined;
      const returningToConnections =
        pending?.browser === b.id &&
        pending.path === `/identity-directories/${directory}/account/connections`;
      const response = redirect(
        returningToConnections
          ? pending!.path
          : pending?.browser === b.id &&
              pending.path === `/identity-directories/${directory}/organization_invitation`
            ? pending.path
            : admin
              ? "/admin/identity-directories"
              : `/identity-directories/${directory}/${cookie(request, `customer_interaction_${directory}`) ? "authorize" : "account"}`,
      );
      if (returningToConnections)
        response.headers.append(
          "Set-Cookie",
          setCookie(config, `customer_return_${directory}`, "", 0),
        );
      response.headers.append(
        "Set-Cookie",
        setCookie(
          config,
          sessionName(directory),
          seal(
            config,
            sessionName(directory),
            { token: result.access_token, csrf: nonce() },
            seconds,
          ),
          seconds,
        ),
      );
      return response;
    }
    const response = document(
      "Request completed",
      <>
        <p>
          The request was processed. If email delivery is required and the account is eligible,
          check your inbox.
        </p>
        {config.localMailboxUrl &&
          [
            "customer_signup",
            "customer_recovery_start",
            "administrator_recovery",
            "customer_verification_resend",
          ].includes(id) && (
            <p>
              This local deployment captures email in its development inbox.{" "}
              <a href={config.localMailboxUrl} target="_blank" rel="noreferrer">
                Open local email inbox
              </a>{" "}
              and follow the verification or recovery link. Messages are not sent to your external
              mailbox.
            </p>
          )}
        <a href={`/${entry[1]}/login`}>Return to sign in</a>
      </>,
    );
    if (validProof) {
      response.headers.append("Set-Cookie", setCookie(config, proofName, "", 0));
      response.headers.append(
        "Set-Cookie",
        setCookie(config, `customer_return_${directory}`, "", 0),
      );
    }
    if (id.includes("password") || id.includes("recovery_complete"))
      response.headers.append("Set-Cookie", setCookie(config, sessionName(directory), "", 0));
    return response;
  }
  if (path.startsWith("/native/")) {
    const id = path.slice("/native/".length),
      op = operation(id);
    if (
      (!op.native && id !== "agent_create") ||
      (op.id.startsWith("passkey_") && !op.id.startsWith("passkey_policy_")) ||
      publicOperation(id) ||
      op.method === "GET" ||
      op.path.includes("/interactions/") ||
      op.id === "external_start" ||
      op.id === "external_link_start" ||
      op.id === "connection_start" ||
      op.id === "connection_callback"
    )
      throw new ApiError(404);
    const params: Record<string, string> = {};
    for (const key of op.params) params[key] = uuid.parse(url.searchParams.get(key));
    const policyScope =
      id.startsWith("passkey_policy_") && url.searchParams.has("client_id")
        ? uuid.parse(url.searchParams.get("client_id"))
        : undefined;
    const ctx = await context(
      request,
      config,
      policyScope ? operation("admin_client_update") : op,
      policyScope ? { ...params, client_id: policyScope } : params,
    );
    const providerPath =
      id === "provider_secret"
        ? `/admin/identity-directories/${params.identity_directory_id}/identity-providers/${params.provider_id}`
        : undefined;
    const connectorPath = `/admin/identity-directories/${params.identity_directory_id}/connectors`;
    if (["agent_provision", "agent_create"].includes(id) && request.method === "GET") {
      const catalog = requireData(
        await dispatch(config, ctx.current.token, "connector_list", params),
      ) as { items: AgentServiceChoice[] };
      return document(
        id === "agent_create" ? "Register existing agent" : "Create agent",
        <AgentSetupForm
          existingApplication={id === "agent_create"}
          services={catalog.items}
          csrf={ctx.current.csrf}
          action={path + url.search}
          cancel={`/admin/identity-directories/${params.identity_directory_id}/agents`}
        />,
      );
    }
    if (request.method === "GET" && ["connector_create", "connector_update"].includes(id)) {
      if (id === "connector_create")
        requireData(await dispatch(config, ctx.current.token, "connector_list", params));
      const current =
        id === "connector_update"
          ? (requireData(
              await dispatch(config, ctx.current.token, "connector_read", params),
            ) as Record<string, unknown>)
          : undefined;
      const kind =
        typeof current?.kind === "string" ? current.kind : (url.searchParams.get("kind") ?? "");
      if (!kind)
        return document(
          "Add connected app",
          <>
            <p>
              Choose a service. Customers connect their own accounts and separately authorize each
              agent.
            </p>
            <nav className="my-6 grid gap-4" aria-label="Connector catalog">
              {[
                ["google_calendar", "Google Calendar"],
                ["google_gmail", "Gmail"],
                ["salesforce", "Salesforce"],
                ["oauth2", "Custom OAuth 2.0 service"],
              ].map(([value, label]) => (
                <a
                  className="rounded border p-4"
                  key={value}
                  href={path + url.search + "&kind=" + value}
                >
                  {label}
                </a>
              ))}
            </nav>
            <a href={connectorPath}>Cancel</a>
          </>,
        );
      if (!["google_calendar", "google_gmail", "salesforce", "oauth2"].includes(kind))
        throw new ApiError(400);
      const scopeCatalog = await loadScopeCatalog(kind);
      const providerName =
        kind === "google_calendar"
          ? "Google Calendar"
          : kind === "google_gmail"
            ? "Gmail"
            : kind === "salesforce"
              ? "Salesforce"
              : "Custom OAuth 2.0 service";
      return document(
        (current ? "Configure " : "Add ") + providerName,
        <>
          <p>
            {["google_calendar", "google_gmail"].includes(kind)
              ? "Create a Web application OAuth client in Google Cloud and configure its consent screen and test users."
              : kind === "salesforce"
                ? "Create an OAuth-enabled external client app in Salesforce. Enable the authorization-code flow with PKCE, require a client secret, and allow openid, profile and refresh_token scopes."
                : "Register a confidential OAuth application with your service. It must support authorization code with PKCE S256, refresh tokens and a bearer-protected account identity endpoint."}
          </p>
          <p className="my-4">
            Save this configuration, copy the exact callback from its detail page into the provider
            settings, then enable connections. Provider endpoints and the client ID are fixed after
            creation; create a new connector to change them.
          </p>
          <NativeForm
            scopeCatalog={scopeCatalog}
            op={{
              ...op,
              fields: [
                ...op.fields
                  .filter(
                    (field) =>
                      !["expected_revision", "kind", "configuration", "scopes"].includes(
                        field.name,
                      ),
                  )
                  .map((field) =>
                    field.name === "name"
                      ? {
                          ...field,
                          label: "Configuration name",
                          description:
                            "A recognizable label, such as Salesforce Production. The provider and configuration key remain unchanged.",
                        }
                      : field,
                  ),
                ...connectorFields(kind).filter((field) => !current || field.name === "scopes"),
              ],
            }}
            action={path + url.search}
            csrf={ctx.current.csrf}
            params={params}
            hidden={{
              kind,
              ...(current
                ? {
                    expected_revision: String(current.revision),
                    client_id: String(current.client_id),
                  }
                : {}),
            }}
            defaults={
              current
                ? {
                    name: String(current.name),
                    enabled: String(current.enabled),
                    scopes: Array.isArray(current.scopes) ? current.scopes.join("\n") : "",
                  }
                : {
                    subject_pointer: "/sub",
                    authentication: "client_secret_post",
                    scopes:
                      kind === "google_calendar"
                        ? "openid\nhttps://www.googleapis.com/auth/calendar.freebusy"
                        : kind === "google_gmail"
                          ? "openid\nhttps://www.googleapis.com/auth/gmail.readonly\nhttps://www.googleapis.com/auth/gmail.compose"
                          : kind === "salesforce"
                            ? "openid\nprofile\nrefresh_token"
                            : "",
                  }
            }
            fieldCopy={{
              client_secret: {
                label: "Client secret",
                description: current
                  ? "Leave blank to keep the saved secret. Stored secrets cannot be viewed."
                  : "Paste the secret from your provider. It is encrypted and never returned.",
              },
              enabled: {
                label: "Allow customer connections",
                description:
                  "Enable after registering the exact callback shown on the connector detail page.",
              },
            }}
            submit={current ? "Save connector" : "Create connector"}
          />
          <a href={connectorPath}>Cancel</a>
        </>,
      );
    }

    if (request.method === "GET" && providerPath)
      return document(
        "Set identity provider client secret",
        <>
          <p>
            Paste the client secret issued by your identity provider for this client ID. For
            Microsoft, use the secret Value, not the secret ID.
          </p>
          <p className="mt-3 text-sm text-muted-foreground">
            This replaces any existing secret. The stored value cannot be viewed. After saving,
            return to setup to configure the callback and enable sign-in.
          </p>
          <NativeForm
            op={op}
            action={path + url.search}
            csrf={ctx.current.csrf}
            params={params}
            submit="Save client secret"
            hidden={
              url.searchParams.has("revision")
                ? { expected_revision: url.searchParams.get("revision")! }
                : {}
            }
          />
          <a href={providerPath}>Back to provider setup</a>
        </>,
      );
    if (request.method === "GET" && id === "passkey_policy_apply")
      return redirect(`/native/passkey_policy_preview${url.search}`);
    if (request.method === "GET" && id === "passkey_policy_preview") {
      return redirect(
        policyScope
          ? `/admin/identity-directories/${params.identity_directory_id}/clients/${policyScope}#authentication`
          : `/admin/identity-directories/${params.identity_directory_id}/authentication-methods`,
      );
    }
    if (request.method === "GET")
      return document(
        op.id.includes("secret") ? "Issue or replace credential" : "Account security",
        <NativeForm
          op={op}
          action={path + url.search}
          csrf={ctx.current.csrf}
          params={params}
          hidden={
            url.searchParams.has("revision")
              ? { expected_revision: url.searchParams.get("revision")! }
              : {}
          }
        />,
      );
    if (request.method !== "POST") throw new ApiError(405);
    const form = await request.formData();
    if (!sameSecret(formText(form, "_csrf"), ctx.current.csrf)) throw new ApiError(403);
    if (["connector_create", "connector_update"].includes(id)) {
      if (form.has("_scope_picker") || form.has("scope_choice")) {
        try {
          form.set("scopes", mergeScopeSelection(form).join("\n"));
        } catch {
          throw new ApiError(400);
        }
      }
      if (id === "connector_update") {
        const stored = requireData(
          await dispatch(config, ctx.current.token, "connector_read", params),
        ) as Record<string, unknown>;
        form.set("kind", String(stored.kind));
        if (typeof stored.configuration === "string")
          form.set("configuration", stored.configuration);
        else form.delete("configuration");
      } else {
        try {
          const configuration = connectorConfiguration(formText(form, "kind"), form);
          if (configuration) form.set("configuration", configuration);
        } catch {
          throw new ApiError(400);
        }
      }
    }
    let input: Record<string, unknown>;
    if (["agent_provision", "agent_create"].includes(id)) {
      const selections = form.getAll("provider_scopes");
      if (!selections.length || selections.length > 100) throw new ApiError(400);
      const providers = new Map<string, Set<string>>();
      for (const value of selections) {
        if (typeof value !== "string") throw new ApiError(400);
        let selected: { connector_id: string; scope: string };
        try {
          selected = JSON.parse(value);
        } catch {
          throw new ApiError(400);
        }
        const connector = uuid.parse(selected.connector_id);
        if (typeof selected.scope !== "string" || !selected.scope || selected.scope.length > 256)
          throw new ApiError(400);
        if (!providers.has(connector)) providers.set(connector, new Set());
        providers.get(connector)!.add(selected.scope);
      }
      input = {
        name: formText(form, "name"),
        ...(id === "agent_create"
          ? { client_id: uuid.parse(formText(form, "client_id")), enabled: true }
          : {
              redirect_uris: formText(form, "redirect_uris")
                .split(/\r?\n/)
                .map((v) => v.trim())
                .filter(Boolean),
            }),
        providers: [...providers].map(([connector_id, scopes]) => ({
          connector_id,
          scopes: [...scopes],
          authorization_duration_seconds: (() => {
            const minutes = Number(formText(form, `duration_${connector_id}`));
            if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440)
              throw new ApiError(400);
            return minutes * 60;
          })(),
        })),
      };
    } else input = parseForm(op, form);
    if (id.startsWith("passkey_policy_") && input.client_id !== policyScope)
      throw new ApiError(400);
    const result = requireData(
      await dispatch(config, ctx.current.token, id, params, input),
    ) as Record<string, unknown>;
    if (id === "passkey_policy_preview") {
      const blockers = Array.isArray(result.blockers) ? (result.blockers as string[]) : [];
      const messages: Record<string, string> = {
        no_authentication_methods: "Keep at least one configured sign-in method enabled.",
        customers_would_lose_access:
          "Some active customers would have no permitted sign-in method. Help them enroll an alternative before disabling their current method.",
        passkeys_disabled: "Enable directory passkeys before requiring them.",
        operator_configuration_missing:
          "The operator must configure the passkey relying-party identity and origins first.",
        users_need_passkey_enrollment:
          "Some active customers need to enroll a passkey before a directory-wide requirement can be enabled.",
        passkey_only_users_would_lose_access:
          "Disabling passkeys would lock out customers who have no other usable sign-in method.",
        applications_require_passkeys: "One or more applications still require passkeys.",
        directory_passkeys_disabled:
          "This directory must allow passkeys before an application can require them.",
      };
      const apply = operation("passkey_policy_apply");
      const application = typeof input.client_id === "string";
      const hidden = {
        client_id: application ? String(input.client_id) : "",
        expected_revision: String(input.expected_revision),
        allow_passwords:
          typeof input.allow_passwords === "boolean" ? String(input.allow_passwords) : "",
        allow_passkeys:
          typeof input.allow_passkeys === "boolean" ? String(input.allow_passkeys) : "",
        require_passkey: String(input.require_passkey),
      };
      const draft = new URLSearchParams();
      for (const key of ["allow_passwords", "allow_passkeys", "require_passkey"])
        if (typeof input[key] === "boolean") draft.set(key, String(input[key]));
      const back = application
        ? `/admin/identity-directories/${params.identity_directory_id}/clients/${String(input.client_id)}`
        : `/admin/identity-directories/${params.identity_directory_id}/authentication-methods?${draft}`;
      return policyDocument(
        request,
        params.identity_directory_id,
        "Authentication policy preview",
        <PolicyReview
          current={result}
          proposed={input}
          blockers={blockers.map(
            (reason) =>
              messages[reason] ?? "The current configuration does not permit this change.",
          )}
          back={back}
          blockingApplications={
            Array.isArray(result.blocking_applications)
              ? result.blocking_applications.map((raw) => {
                  const app = raw as { id: string; name: string };
                  return {
                    id: uuid.parse(app.id),
                    name: app.name,
                    href: `/admin/identity-directories/${params.identity_directory_id}/clients/${uuid.parse(app.id)}#authentication`,
                  };
                })
              : []
          }
          blockingApplicationCount={Number(result.blocking_application_count ?? 0)}
          canReadApplications={result.can_read_applications === true}
          applicationsHref={`/admin/identity-directories/${params.identity_directory_id}/clients`}
          actions={
            !blockers.length && (
              <NativeForm
                op={apply}
                action={`/native/passkey_policy_apply${url.search}`}
                csrf={ctx.current.csrf}
                params={params}
                hidden={hidden}
                submit="Apply changes"
              />
            )
          }
        />,
        policyScope,
      );
    }
    if (id === "passkey_policy_apply")
      return policyDocument(
        request,
        params.identity_directory_id,
        "Authentication policy applied",
        <>
          <p>
            The reviewed requirement is active. Existing permissions and assignments still control
            access.
          </p>
          <a
            href={
              policyScope
                ? `/admin/identity-directories/${params.identity_directory_id}/clients/${policyScope}#authentication`
                : `/admin/identity-directories/${params.identity_directory_id}/authentication-methods`
            }
          >
            {policyScope ? "Return to application" : "Return to authentication methods"}
          </a>
        </>,
        policyScope,
      );
    if (id === "agent_create")
      return redirect(
        `/admin/identity-directories/${params.identity_directory_id}/agents/${uuid.parse(result.id)}`,
      );
    if (id === "agent_provision") {
      const agent = result.agent as { id: string; client_id: string };
      return document(
        "Agent created",
        <>
          <p>
            Your agent and OAuth client are ready. Save this secret now in your agent backend; it
            cannot be retrieved later.
          </p>
          <p className="mt-4">Client ID: {agent.client_id}</p>
          <pre className="my-4 whitespace-pre-wrap break-all rounded border p-4">
            {String(result.client_secret)}
          </pre>
          <p>
            Customer assignments and roles still control who can approve this agent. Configure them
            from the linked application, then test customer consent.
          </p>
          <a
            href={`/admin/identity-directories/${params.identity_directory_id}/agents/${uuid.parse(agent.id)}`}
          >
            Continue to agent setup
          </a>
        </>,
      );
    }
    if (["connector_create", "connector_update"].includes(id))
      return redirect(`${connectorPath}/${uuid.parse(result.id)}`);
    if (providerPath) return redirect(providerPath);
    if (typeof result.client_secret === "string")
      return document(
        "Save your new client secret",
        <>
          <p>
            This value is displayed once. Select and save it in your secret manager before leaving.
          </p>
          <pre className="whitespace-pre-wrap break-all p-4 border rounded">
            {result.client_secret}
          </pre>
          <a href="/admin/identity-directories">Done</a>
        </>,
      );
    const response = redirect(
      ctx.directory ? `/identity-directories/${ctx.directory}/account` : "/admin/account",
    );
    if (id.includes("password") || id.includes("logout")) {
      response.headers.set(
        "Location",
        ctx.directory ? `/identity-directories/${ctx.directory}/login` : "/admin/login",
      );
      response.headers.append("Set-Cookie", setCookie(config, sessionName(ctx.directory), "", 0));
    }
    return response;
  }
  return hostedInteraction(request, config);
}
async function hostedInteraction(request: Request, config: Config): Promise<Response | undefined> {
  const url = new URL(request.url);
  if (url.pathname === "/authorize") {
    const directory = uuid.parse(url.searchParams.get("identity_directory_id")),
      handle = url.searchParams.get("interaction") ?? "";
    if (handle.length > 1024 || handle.split(".").length !== 3) throw new ApiError(400);
    const b = browser(request, config),
      name = `customer_interaction_${directory}`;
    const freshLogin = url.searchParams.get("prompt") === "login";
    const response = redirect(
      `/identity-directories/${directory}/${freshLogin ? "login" : "authorize"}`,
    );
    if (freshLogin)
      response.headers.append("Set-Cookie", setCookie(config, sessionName(directory), "", 0));
    response.headers.append("Set-Cookie", b.header);
    response.headers.append(
      "Set-Cookie",
      setCookie(config, name, seal(config, name, { handle, browser: b.id }, 600), 600),
    );
    return response;
  }
  const match = url.pathname.match(/^\/identity-directories\/([0-9a-f-]{36})\/authorize$/);
  if (!match) return;
  const directory = uuid.parse(match[1]),
    name = `customer_interaction_${directory}`,
    b = browser(request, config);
  const flow = unseal<{ handle: string; browser: string }>(config, name, cookie(request, name));
  if (!flow || flow.browser !== b.id) throw new ApiError(400);
  const current = session(request, config, directory);
  if (!current) return redirect(`/identity-directories/${directory}/login`);
  if (!["GET", "POST"].includes(request.method)) throw new ApiError(405);
  const postedForm = request.method === "POST" ? await request.formData() : undefined;
  if (postedForm && !sameSecret(formText(postedForm, "_csrf"), b.id)) throw new ApiError(403);
  if (postedForm) {
    const allowed = new Set(["_csrf", "_action", "approve", "connection", "duration_seconds"]);
    for (const key of postedForm.keys())
      if (!allowed.has(key) || postedForm.getAll(key).length !== 1) throw new ApiError(400);
    if (postedForm.has("duration_seconds")) {
      const value = formText(postedForm, "duration_seconds");
      if (!/^[0-9]{1,5}$/.test(value) || Number(value) < 1 || Number(value) > 86400)
        throw new ApiError(400);
    }
  }
  const client = api(config, current.token),
    params = {
      path: {
        identity_directory_id: directory,
        interaction_id: uuid.parse(flow.handle.split(".")[0]),
      },
    },
    headers = { "X-Interaction-Proof": flow.handle };
  const readView = async () =>
    requireData(
      await client.GET(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}",
        { params, headers },
      ),
    );
  let view = await readView();
  let durationUnavailable = false;
  if (view.delegation || view.passkey_required) {
    const eligibility = requireData(
      await client.POST(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authentication",
        { params, headers },
      ),
    );
    if (eligibility.status === "passkey_required")
      return document(
        "This application requires a passkey",
        <>
          <p>
            Sign in with a passkey for this customer account. If you have not enrolled one yet,
            verify your existing sign-in method and set up your first passkey before returning to
            this request.
          </p>
          <nav className="my-6 grid gap-3">
            <a href={`/identity-directories/${directory}/passkeys/login`}>Sign in with a passkey</a>
            <a href={`/identity-directories/${directory}/passkeys/enroll`}>Set up a passkey</a>
          </nav>
          <p>
            Existing permissions, organization membership and application assignments still apply.
            An expired or already-bound request must be restarted from the application.
          </p>
        </>,
      );
    if (eligibility.status === "reauthentication_required") {
      const response = redirect(`/identity-directories/${directory}/login`);
      response.headers.append("Set-Cookie", setCookie(config, sessionName(directory), "", 0));
      return response;
    }
    if (eligibility.status === "restart_required" && eligibility.redirect_uri) {
      const response = externalNavigation(eligibility.redirect_uri);
      response.headers.append("Set-Cookie", setCookie(config, name, "", 0));
      return response;
    }
    durationUnavailable = eligibility.status === "duration_unavailable";
    if (eligibility.status !== "ready" && !durationUnavailable) throw new ApiError(400);
  }
  if (postedForm) {
    const form = postedForm;
    const action = formText(form, "_action");
    if (action && action !== "switch_account") throw new ApiError(400);
    if (action === "switch_account") {
      const existing = view;
      let response: Response;
      if (existing.authenticated) {
        // A bound interaction must never be reassigned to another customer/session.
        requireData(
          await client.POST(
            "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authenticate",
            { params, headers },
          ),
        );
        requireData(
          await client.POST(
            "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/consent",
            { params, headers, body: { approve: false } },
          ),
        );
        response = document(
          "Sign in with a different account",
          <>
            <p>This consent request has been canceled. No access was granted.</p>
            <p className="mt-3">
              Sign in with the other customer account, then restart sign-in or Connect from the
              application.
            </p>
            <a
              className="mt-5 inline-block text-primary underline"
              href={`/identity-directories/${directory}/login`}
            >
              Continue to sign in
            </a>
          </>,
        );
        response.headers.append("Set-Cookie", setCookie(config, name, "", 0));
      } else {
        // An unbound login request retains its original proof, redirect, state and PKCE.
        response = redirect(`/identity-directories/${directory}/login`);
      }
      response.headers.append("Set-Cookie", setCookie(config, sessionName(directory), "", 0));
      return response;
    }
    requireData(
      await client.POST(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authenticate",
        { params, headers },
      ),
    );
    const result = requireData(
      await client.POST(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/consent",
        {
          params,
          headers,
          body: {
            approve: form.get("approve") === "true",
            ...(() => {
              const selected = formText(form, "connection");
              if (!selected) return {};
              const [id, generation] = selected.split(":");
              return {
                connection_id: uuid.parse(id),
                connection_generation: Number(generation),
                ...(form.has("duration_seconds")
                  ? { duration_seconds: Number(formText(form, "duration_seconds")) }
                  : {}),
              };
            })(),
          },
        },
      ),
    );
    const response = externalNavigation(result.redirect_uri);
    response.headers.append("Set-Cookie", setCookie(config, name, "", 0));
    return response;
  }
  const profile = requireData(
    await client.GET("/v1/identity-directories/{identity_directory_id}/me", {
      params: { path: { identity_directory_id: directory } },
    }),
  );
  if (view.delegation) {
    requireData(
      await client.POST(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authenticate",
        { params, headers },
      ),
    );
    view = await readView();
  }
  const reconnects = new Map(
    view.delegation?.connections.map((connection) => [connection.id, connection]) ?? [],
  );
  let differentPermissionConnection = false;
  if (view.delegation) {
    const owned = requireData(
      await client.GET("/v1/identity-directories/{identity_directory_id}/me/connections", {
        params: { path: { identity_directory_id: directory } },
      }),
    );
    for (const connection of owned.items ?? []) {
      if (connection.connector_id !== view.delegation.connector_id) continue;
      const requested = view.delegation.provider_scopes;
      if (
        connection.scopes.length !== requested.length ||
        !connection.scopes.every((scope) => requested.includes(scope))
      ) {
        differentPermissionConnection = true;
        continue;
      }
      if (
        connection.connector_id === view.delegation.connector_id &&
        !reconnects.has(connection.id)
      )
        reconnects.set(connection.id, {
          id: connection.id,
          subject: connection.account_subject,
          account_email: connection.account_email,
          generation: connection.generation,
        });
    }
  }
  const connectionError = (
    {
      cancelled:
        "Service connection was canceled. You can retry or cancel this application request.",
      changed:
        "The connection changed. Reconnect the existing account below before approving access.",
      invalid:
        "The connection could not be verified. Start a new Connect request from the application.",
      unavailable:
        "The connection service is unavailable. Retry from this request; no application access has been approved.",
    } as Record<string, string>
  )[url.searchParams.get("connection_error") ?? ""];
  if (view.delegation)
    return document(
      `${view.delegation.is_agent ? "Delegate access to" : "Allow access for"} ${view.delegation.name}`,
      <AgentDelegationConsent
        delegation={view.delegation}
        loginScopes={view.scopes}
        profile={profile}
        directory={directory}
        csrf={b.id}
        connectionCsrf={current.csrf}
        authenticated={view.authenticated}
        reconnects={[...reconnects.values()]}
        differentPermissions={differentPermissionConnection}
        durationUnavailable={durationUnavailable}
        error={
          durationUnavailable
            ? errorMessage(400, "authorization_duration_unavailable")
            : connectionError
        }
      />,
      200,
      true,
      true,
    );
  return document(
    `${view.client_name} wants access to your account`,
    <>
      <p className="mt-3 text-sm leading-6 text-muted-foreground">
        Review what this application is requesting before you continue.
      </p>
      <ConsentAccount
        displayName={profile.display_name}
        identifier={profile.identifier}
        csrf={b.id}
        restartRequired={view.authenticated}
      />
      <ConsentPermissions scopes={view.scopes} />
      {view.organization_id && (
        <p className="my-4 break-all text-sm">Organization: {view.organization_id}</p>
      )}
      <details className="my-4 rounded-lg border bg-muted/30 p-3 text-sm">
        <summary className="cursor-pointer font-medium">Request details</summary>
        <dl className="mt-4 space-y-2">
          <dt>Requested scopes</dt>
          <dd className="break-all font-mono text-xs">{view.scopes.join(" ")}</dd>
          <dt>Return address</dt>
          <dd className="break-all">{view.redirect_uri}</dd>
        </dl>
      </details>
      <form method="post" className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <input type="hidden" name="_csrf" value={b.id} />
        <button className="rounded-lg border px-4 py-3" name="approve" value="false" formNoValidate>
          Cancel
        </button>
        <button
          className="rounded-lg bg-primary px-4 py-3 text-primary-foreground"
          name="approve"
          value="true"
        >
          Allow access
        </button>
      </form>
      <p className="mt-5 text-center text-xs text-muted-foreground">
        Only continue if you trust this application with the access listed above.
      </p>
    </>,
    200,
    true,
  );
}
