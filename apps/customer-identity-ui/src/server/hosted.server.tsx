import { ConsentAccount, ConsentPermissions } from "../features/hosted/consent";
import { AgentSetupForm, type AgentServiceChoice } from "../features/hosted/agent-setup";
import { connectorFields, connectorConfiguration } from "../features/hosted/connector-config";
import {
  Field,
  FieldLabel,
  FieldDescription,
  ProviderSignInButton,
} from "@auth360/identity-core-ui";
import { externalSignInError } from "../features/hosted/external-error";
import { formText } from "../lib/operations";
import { api, ApiError, requireData } from "./api/client.server";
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
                ? options?.providers.length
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
          {["login", "signup"].includes(kind) && (
            <nav className="grid gap-3">
              {kind === "login" && <a href={`/${entry[1]}/recovery`}>Forgot password?</a>}
              {kind === "signup" && (
                <a href={`/${entry[1]}/login`}>Already have an account? Sign in</a>
              )}
              {kind === "login" && options?.signup_policy === "open" && (
                <a href={`/${entry[1]}/signup`}>Create an account</a>
              )}
              {options?.providers.map((p) => (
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
      !op.native ||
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
    const ctx = await context(request, config, op, params);
    const providerPath =
      id === "provider_secret"
        ? `/admin/identity-directories/${params.identity_directory_id}/identity-providers/${params.provider_id}`
        : undefined;
    const connectorPath = `/admin/identity-directories/${params.identity_directory_id}/connectors`;
    if (id === "agent_provision" && request.method === "GET") {
      const catalog = requireData(
        await dispatch(config, ctx.current.token, "connector_list", params),
      ) as { items: AgentServiceChoice[] };
      return document(
        "Create agent",
        <AgentSetupForm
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
            op={{
              ...op,
              fields: [
                ...op.fields.filter(
                  (field) =>
                    !["expected_revision", "kind", "configuration", "scopes"].includes(field.name),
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
    if (id === "agent_provision") {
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
        redirect_uris: formText(form, "redirect_uris")
          .split(/\r?\n/)
          .map((v) => v.trim())
          .filter(Boolean),
        providers: [...providers].map(([connector_id, scopes]) => ({
          connector_id,
          scopes: [...scopes],
        })),
      };
    } else input = parseForm(op, form);
    const result = requireData(
      await dispatch(config, ctx.current.token, id, params, input),
    ) as Record<string, unknown>;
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
  const client = api(config, current.token),
    params = {
      path: {
        identity_directory_id: directory,
        interaction_id: uuid.parse(flow.handle.split(".")[0]),
      },
    },
    headers = { "X-Interaction-Proof": flow.handle };
  if (request.method === "POST") {
    const form = await request.formData();
    if (!sameSecret(formText(form, "_csrf"), b.id)) throw new ApiError(403);
    const action = formText(form, "_action");
    if (action && action !== "switch_account") throw new ApiError(400);
    if (action === "switch_account") {
      const existing = requireData(
        await client.GET(
          "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}",
          { params, headers },
        ),
      );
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
                duration_seconds: Number(formText(form, "duration_seconds") || 3600),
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
  const readView = async () =>
    requireData(
      await client.GET(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}",
        { params, headers },
      ),
    );
  let view = await readView();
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
  return document(
    `${view.client_name} wants access to your account`,
    <>
      <p className="mt-3 text-sm leading-6 text-muted-foreground">
        Review what this application is requesting before you continue.
      </p>
      {connectionError && (
        <p role="alert" className="my-4 rounded border p-3 text-sm">
          {connectionError}
        </p>
      )}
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
        <summary className="cursor-pointer rounded font-medium focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring">
          Request details
        </summary>
        <dl className="mt-4 space-y-2">
          <dt className="text-muted-foreground">Requested scopes</dt>
          <dd className="break-words font-mono text-xs">{view.scopes.join(" ")}</dd>
          <dt className="pt-2 text-muted-foreground">Return address</dt>
          <dd className="break-all">{view.redirect_uri}</dd>
        </dl>
      </details>
      {view.delegation && (
        <section className="my-6 space-y-3 rounded-lg border p-4">
          <h2 className="font-semibold">
            Allow {view.delegation.name} to use {view.delegation.service}?
          </h2>
          <p>
            This application backend may receive a provider access token with the permissions below.
            Your provider's token lifetime may extend beyond this local approval. The application
            may share permitted data with its model.
          </p>
          <ConsentPermissions scopes={view.delegation.provider_scopes} />
          <p>
            Revocation blocks future credential delivery. Already delivered provider tokens and
            already sent requests follow the provider's expiry and revocation behavior. Connecting a
            service alone does not approve this application.
          </p>
          {view.delegation.connections.length === 0 && (
            <p>
              {reconnects.size
                ? "Reconnect your saved service account, then approve this application's access."
                : "Connect your service account first, then return here to decide whether to allow this agent."}
            </p>
          )}
          {[...reconnects.values()].map((connection) => (
            <form
              key={connection.id}
              method="post"
              action={`/identity-directories/${directory}/connections/${view.delegation!.connector_id}/start`}
            >
              <input type="hidden" name="_csrf" value={current.csrf} />
              <input type="hidden" name="return_to_consent" value="true" />
              <input type="hidden" name="reconnect_id" value={connection.id} />
              <p className="mb-2 text-sm break-all">Saved account: {connection.subject}</p>
              <button className="rounded border px-4 py-2">
                Reconnect {view.delegation!.service}
              </button>
              <p className="mt-2 text-sm text-muted-foreground">
                Renew this account's connection, then review access for this application again.
              </p>
            </form>
          ))}
          <form
            method="post"
            action={`/identity-directories/${directory}/connections/${view.delegation.connector_id}/start`}
          >
            <input type="hidden" name="_csrf" value={current.csrf} />
            <input type="hidden" name="return_to_consent" value="true" />
            <button className="rounded border px-4 py-2">
              {differentPermissionConnection && !reconnects.size
                ? "Connect with requested permissions"
                : reconnects.size
                  ? "Connect a different account"
                  : `Connect ${view.delegation.service}`}
            </button>
            {differentPermissionConnection && !reconnects.size && (
              <p className="mt-2 text-sm text-muted-foreground">
                Your saved connection has different permissions. You can use the same service
                account and approve a separate connection for this request's permissions.
              </p>
            )}
          </form>
        </section>
      )}
      <form method="post" className="space-y-4">
        <input type="hidden" name="_csrf" value={b.id} />
        {view.delegation && (
          <>
            <Field>
              <FieldLabel htmlFor="consent-connection">Connected account</FieldLabel>
              <select
                id="consent-connection"
                name="connection"
                required
                className="mt-2 block w-full rounded border bg-background p-2"
                defaultValue={
                  view.delegation.connections.length === 1
                    ? `${view.delegation.connections[0].id}:${view.delegation.connections[0].generation}`
                    : ""
                }
              >
                <option value="" disabled>
                  Choose your connected account
                </option>
                {view.delegation.connections.map((c) => (
                  <option key={c.id} value={`${c.id}:${c.generation}`}>
                    {c.subject}
                  </option>
                ))}
              </select>
              <FieldDescription>Only this connected account can be used.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="consent-duration">Access expires after</FieldLabel>
              <select
                id="consent-duration"
                name="duration_seconds"
                className="mt-2 block w-full rounded border bg-background p-2"
                defaultValue="3600"
              >
                <option value="3600">1 hour (recommended)</option>
                <option value="86400">24 hours</option>
              </select>
            </Field>
          </>
        )}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <button
            className="w-full rounded-lg border bg-background px-4 py-2.5 text-sm font-medium hover:bg-muted focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring"
            name="approve"
            value="false"
            formNoValidate
          >
            Cancel
          </button>
          <button
            disabled={!!view.delegation && view.delegation.connections.length === 0}
            className="w-full rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-primary-foreground focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring disabled:opacity-50"
            name="approve"
            value="true"
          >
            Allow access
          </button>
        </div>
      </form>
      <p className="mt-5 text-center text-xs leading-5 text-muted-foreground">
        Only continue if you trust this application with the access listed above.
      </p>
    </>,
    200,
    true,
  );
}
