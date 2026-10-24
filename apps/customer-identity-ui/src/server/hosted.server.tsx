import { ProviderSignInButton } from "@auth360/identity-console-ui";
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
      const response = redirect(
        pending?.browser === b.id &&
          pending.path === `/identity-directories/${directory}/organization_invitation`
          ? pending.path
          : admin
            ? "/admin/identity-directories"
            : `/identity-directories/${directory}/${cookie(request, `customer_interaction_${directory}`) ? "authorize" : "account"}`,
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
      op.id === "external_link_start"
    )
      throw new ApiError(404);
    const params: Record<string, string> = {};
    for (const key of op.params) params[key] = uuid.parse(url.searchParams.get(key));
    const ctx = await context(request, config, op, params);
    const providerPath =
      id === "provider_secret"
        ? `/admin/identity-directories/${params.identity_directory_id}/identity-providers/${params.provider_id}`
        : undefined;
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
    const result = requireData(
      await dispatch(config, ctx.current.token, id, params, parseForm(op, form)),
    ) as Record<string, unknown>;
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
    const response = redirect(`/identity-directories/${directory}/authorize`);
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
    requireData(
      await client.POST(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authenticate",
        { params, headers },
      ),
    );
    const result = requireData(
      await client.POST(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/consent",
        { params, headers, body: { approve: form.get("approve") === "true" } },
      ),
    );
    const response = externalNavigation(result.redirect_uri);
    response.headers.append("Set-Cookie", setCookie(config, name, "", 0));
    return response;
  }
  const view = requireData(
    await client.GET(
      "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}",
      { params, headers },
    ),
  );
  return document(
    `Continue to ${view.client_name}`,
    <>
      <p>This application requests:</p>
      <ul className="list-disc pl-6">
        {view.scopes.map((s) => (
          <li key={s}>{s}</li>
        ))}
      </ul>
      {view.organization_id && <p>Organization: {view.organization_id}</p>}
      <p className="break-all my-4">Return address: {view.redirect_uri}</p>
      <form method="post">
        <input type="hidden" name="_csrf" value={b.id} />
        <button
          className="rounded bg-primary text-primary-foreground px-4 py-2 mr-4"
          name="approve"
          value="true"
        >
          Allow access
        </button>
        <button className="underline" name="approve" value="false">
          Deny
        </button>
      </form>
    </>,
  );
}
