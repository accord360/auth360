import { randomBytes } from "node:crypto";
import { z } from "zod";
import type { components } from "@auth360/api-client/managed";
import { managementApi, standaloneApi, unwrap } from "./api.server";
import { cookie, documentPage, establishSession, redirect, sessionHandle } from "./auth.server";
import { ApiFailure } from "./http.server";
import type { WebConfig } from "./config.server";
import { Button } from "@auth360/identity-core-ui/components/button";
import { Input } from "@auth360/identity-core-ui/components/input";
import {
  Field,
  FieldLabel,
  FieldDescription,
  FieldError,
} from "@auth360/identity-core-ui/components/field";

const BINDING = "auth360_federation_binding";
const REALM_SESSION = "auth360_realm_session";
const realmPattern = /^rlm_[A-Za-z0-9_-]+$/;
const providerPattern = /^idp_[A-Za-z0-9_-]+$/;
const field = (form: FormData, key: string) => {
  const value = form.get(key);
  return typeof value === "string" ? value : "";
};
function browserCookie(config: WebConfig, value: string, age = 300) {
  return `${BINDING}=${value}; Path=/auth/federation; HttpOnly; SameSite=Lax; Max-Age=${age}${config.secureCookies ? "; Secure" : ""}`;
}
function ownSession(request: Request, realm?: string) {
  if (!realm) return sessionHandle(request);
  const handle = cookie(request, REALM_SESSION);
  if (!handle || !/^rss\.[A-Za-z0-9_-]{32,}$/.test(handle) || handle.length > 512)
    throw new ApiFailure(401, "UNAUTHORIZED", "Sign in to this Realm to manage your account.");
  return handle;
}
async function choices(config: WebConfig, realm?: string) {
  const api = managementApi(config);
  return realm
    ? unwrap(
        await api.GET("/realm/{realm_id}/authentication/providers", {
          params: { path: { realm_id: realm } },
        }),
      )
    : unwrap(await api.GET("/authentication/providers"));
}
async function methods(config: WebConfig, session: string, realm?: string) {
  const api = managementApi(config);
  const body = { session_handle: session };
  return realm
    ? unwrap(
        await api.POST("/realm/{realm_id}/authentication/methods", {
          params: { path: { realm_id: realm } },
          body,
        }),
      )
    : unwrap(await api.POST("/authentication/methods", { body }));
}
function errorPage(message: string) {
  return documentPage(
    "Authentication",
    <>
      <h1>Unable to complete authentication</h1>
      <p role="alert">{message}</p>
      <a href="/login">Return to sign in</a>
    </>,
  );
}
/** All secrets and continuations stay in native documents, cookies and server-to-server requests. */
export async function federationRoute(
  request: Request,
  config: WebConfig,
): Promise<Response | undefined> {
  const url = new URL(request.url);
  const match =
    /^\/auth\/federation\/(management|realm\/(rlm_[A-Za-z0-9_-]+))(?:\/(start|callback))?$/.exec(
      url.pathname,
    );
  if (match) {
    const realm = match[2];
    const base = `/auth/federation/${match[1]}`;
    try {
      if (!match[3] && request.method === "GET") {
        const intent = url.searchParams.get("intent") ?? "login";
        if (!["login", "link", "signup"].includes(intent))
          return errorPage("Invalid sign-in request.");
        if (intent === "link") await methods(config, ownSession(request, realm), realm);
        const providers = await choices(config, realm);
        const interaction = url.searchParams.get("interaction") ?? "";
        if (interaction && !/^aix\.[A-Za-z0-9_-]{32,}$/.test(interaction))
          return errorPage("Invalid application sign-in request.");
        return documentPage(
          "External sign-in",
          <>
            <h1>
              {intent === "link"
                ? "Link a sign-in account"
                : intent === "signup"
                  ? "Create your account"
                  : "Sign in with a provider"}
            </h1>
            {providers.length === 0 && <p>No external sign-in providers are enabled.</p>}
            {providers
              .filter((p) => intent !== "signup" || p.allow_signup)
              .map((p) => (
                <form key={p.id} method="post" action={`${base}/start`}>
                  <input type="hidden" name="provider_id" value={p.id} />
                  <input type="hidden" name="intent" value={intent} />
                  <input type="hidden" name="interaction" value={interaction} />
                  {intent === "signup" && !realm && (
                    <Field>
                      <FieldLabel htmlFor={`tenant-${p.id}`}>New Tenant name</FieldLabel>
                      <Input id={`tenant-${p.id}`} name="tenant_name" maxLength={120} />
                      <FieldDescription>
                        Leave blank only when joining through an existing invitation.
                      </FieldDescription>
                    </Field>
                  )}
                  <Button type="submit">Continue with {p.name}</Button>
                </form>
              ))}
            {!realm && intent === "login" && (
              <a href={`${base}?intent=signup`}>Create an account with a provider</a>
            )}
          </>,
        );
      }
      if (match[3] === "start" && request.method === "POST") {
        const form = await request.formData();
        const parsed = z
          .object({
            provider_id: z.string().regex(providerPattern),
            intent: z.enum(["login", "link", "signup"]),
            tenant_name: z.string().max(120),
          })
          .safeParse({
            provider_id: field(form, "provider_id"),
            intent: field(form, "intent"),
            tenant_name: field(form, "tenant_name"),
          });
        if (!parsed.success) return errorPage("Check the sign-in details and try again.");
        const binding = randomBytes(32).toString("base64url");
        const body = {
          ...parsed.data,
          tenant_name: parsed.data.tenant_name || null,
          browser_binding: binding,
          session_handle: parsed.data.intent === "link" ? ownSession(request, realm) : null,
          interaction: field(form, "interaction") || null,
        };
        const api = managementApi(config);
        const result = realm
          ? unwrap(
              await api.POST("/realm/{realm_id}/authentication/start", {
                params: { path: { realm_id: realm } },
                body,
              }),
            )
          : unwrap(await api.POST("/authentication/start", { body }));
        const target = new URL(result.authorization_url);
        if (target.protocol !== "https:")
          return errorPage("Provider configuration is unavailable.");
        const response = redirect(target.href);
        response.headers.append("Set-Cookie", browserCookie(config, binding));
        return response;
      }
      if (match[3] === "callback" && request.method === "GET") {
        const binding = cookie(request, BINDING);
        const state = url.searchParams.get("state");
        const code = url.searchParams.get("code");
        if (
          !binding ||
          !state ||
          !code ||
          url.searchParams.has("error") ||
          state.length > 512 ||
          code.length > 8192
        )
          return errorPage("This sign-in expired or was declined. Start a new sign-in.");
        const body = {
          state,
          code,
          browser_binding: binding,
          session_handle:
            cookie(request, realm ? REALM_SESSION : "auth360_management_session") ?? null,
        };
        const api = managementApi(config);
        const result = realm
          ? unwrap(
              await api.POST("/realm/{realm_id}/authentication/complete", {
                params: { path: { realm_id: realm } },
                body,
              }),
            )
          : unwrap(await api.POST("/authentication/complete", { body }));
        const target = result.interaction
          ? `/login?interaction=${encodeURIComponent(result.interaction)}`
          : realm
            ? `/account/realm/${realm}/security`
            : "/console";
        const response = realm
          ? redirect(target)
          : establishSession(config, result.session_handle, result.session_expires_at, target);
        if (realm) {
          const age = Math.floor((Date.parse(result.session_expires_at) - Date.now()) / 1000);
          if (!/^rss\.[A-Za-z0-9_-]{32,}$/.test(result.session_handle) || age < 1 || age > 86400)
            return errorPage("Unable to establish a Realm session.");
          response.headers.append(
            "Set-Cookie",
            `${REALM_SESSION}=${result.session_handle}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${config.secureCookies ? "; Secure" : ""}`,
          );
        }
        response.headers.append("Set-Cookie", browserCookie(config, "", 0));
        return response;
      }
      return new Response("Method not allowed", { status: 405 });
    } catch (error) {
      return errorPage(
        error instanceof ApiFailure
          ? error.message
          : "Sign-in is temporarily unavailable. Try again.",
      );
    }
  }
  const account = /^\/account(?:\/realm\/(rlm_[A-Za-z0-9_-]+))?\/security$/.exec(url.pathname);
  if (account) {
    const realm = account[1];
    if (realm && !realmPattern.test(realm)) return undefined;
    const handle = ownSession(request, realm);
    const api = managementApi(config);
    let message: string | undefined;
    if (request.method === "POST") {
      const form = await request.formData();
      try {
        if (field(form, "action") === "password") {
          const password = z.string().min(12).max(1024).parse(field(form, "password"));
          const body = { session_handle: handle, password };
          if (realm)
            unwrap(
              await api.POST("/realm/{realm_id}/authentication/password", {
                params: { path: { realm_id: realm } },
                body,
              }),
            );
          else unwrap(await api.POST("/authentication/password", { body }));
        } else if (field(form, "action") === "unlink") {
          const body = { session_handle: handle, identity_id: field(form, "identity_id") };
          if (realm)
            unwrap(
              await api.POST("/realm/{realm_id}/authentication/unlink", {
                params: { path: { realm_id: realm } },
                body,
              }),
            );
          else unwrap(await api.POST("/authentication/unlink", { body }));
        } else return errorPage("Unknown account operation.");
        return redirect(url.pathname);
      } catch (error) {
        message = error instanceof ApiFailure ? error.message : "Check your input and try again.";
      }
    } else if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });
    const data = await methods(config, handle, realm);
    const base = `/auth/federation/${realm ? `realm/${realm}` : "management"}`;
    return documentPage(
      "Account security",
      <>
        <h1>Account security</h1>
        {message && <p role="alert">{message}</p>}
        {data.password_setup_recommended && (
          <p role="status">
            Set up a password to add another way to sign in. You can continue using your external
            account.
          </p>
        )}
        {data.password_setup_recommended && (
          <form method="post">
            <input type="hidden" name="action" value="password" />
            <Field>
              <FieldLabel htmlFor="new-password">New password</FieldLabel>
              <Input
                id="new-password"
                name="password"
                type="password"
                autoComplete="new-password"
                minLength={12}
                maxLength={1024}
                required
              />
              <FieldDescription>
                Use at least 12 characters. Recent authentication is required.
              </FieldDescription>
              <FieldError>{message}</FieldError>
            </Field>
            <Button type="submit">Set password</Button>
          </form>
        )}
        {!data.local_password_allowed && (
          <p>Your sign-in policy does not permit local passwords.</p>
        )}
        {data.has_password && data.local_password_allowed && <p>A local password is enrolled.</p>}
        <h2>Linked sign-in accounts</h2>
        {data.identities.map((identity) => (
          <form key={identity.id} method="post">
            <p>{identity.provider_name}</p>
            <input type="hidden" name="action" value="unlink" />
            <input type="hidden" name="identity_id" value={identity.id} />
            <Button variant="outline" type="submit">
              Unlink {identity.provider_name}
            </Button>
          </form>
        ))}
        <a href={`${base}?intent=link`}>Link another account</a>
        {!realm && <a href="/console">Return to console</a>}
      </>,
    );
  }
  try {
    return await providerAdministration(request, config);
  } catch (error) {
    if (
      !/^\/management\/login-providers(?:\/|$)/.test(new URL(request.url).pathname) ||
      !(error instanceof ApiFailure) ||
      ![401, 403, 404].includes(error.status)
    )
      throw error;
    const signedOut = error.status === 401;
    const response = documentPage(
      signedOut ? "Sign in required" : "Management providers unavailable",
      <>
        <h1>{signedOut ? "Sign in to continue" : "Management sign-in providers unavailable"}</h1>
        <p role="alert">
          {signedOut
            ? "Sign in with a platform administrator account to manage Auth360's login providers."
            : "This page requires platform-administrator access. The requested provider may also be unavailable."}
        </p>
        <p className="text-sm text-muted-foreground">
          These providers control sign-in to the Auth360 console. To configure Google or another
          provider for your application, open your Realm and choose Sign-in providers.
        </p>
        <div className="flex flex-wrap gap-3">
          <Button asChild>
            <a href="/console">Return to console</a>
          </Button>
          {signedOut && (
            <Button asChild variant="outline">
              <a href="/login">Sign in</a>
            </Button>
          )}
        </div>
      </>,
    );
    return new Response(response.body, { status: error.status, headers: response.headers });
  }
}

async function providerAdministration(
  request: Request,
  config: WebConfig,
): Promise<Response | undefined> {
  const path = new URL(request.url).pathname;
  const management = /^\/management\/login-providers(?:\/(new|idp_[A-Za-z0-9_-]+))?$/.exec(path);
  const managed =
    /^\/tenants\/(tnt_[A-Za-z0-9_-]+)\/realms\/(rlm_[A-Za-z0-9_-]+)\/login-providers(?:\/(new|idp_[A-Za-z0-9_-]+))?$/.exec(
      path,
    );
  const standalone =
    /^\/realm\/(rlm_[A-Za-z0-9_-]+)\/login-providers(?:\/(new|idp_[A-Za-z0-9_-]+))?$/.exec(path);
  if (!management && !managed && !standalone) return undefined;
  if (
    !management &&
    ((config.mode === "management" && !managed) ||
      (config.mode !== "management" && (!standalone || standalone[1] !== config.realmId)))
  )
    throw new ApiFailure(404, "NOT_FOUND", "Realm unavailable.");
  if (!["GET", "POST"].includes(request.method))
    return new Response("Method not allowed", { status: 405 });
  // Realm administration GETs are rendered by the console router.
  if (!management && request.method === "GET") return undefined;
  const tenant_id = managed?.[1] ?? "";
  const realm_id = managed?.[2] ?? standalone?.[1] ?? "";
  const action = management?.[1] ?? managed?.[3] ?? standalone?.[2];
  const base = management
    ? "/management/login-providers"
    : managed
      ? `/tenants/${tenant_id}/realms/${realm_id}/login-providers`
      : `/realm/${realm_id}/login-providers`;
  const session = sessionHandle(request);
  const api = managementApi(config, session);
  const standaloneClient = standaloneApi(config, session);
  const params = { path: { tenant_id, realm_id, provider_id: action ?? "" } };
  const providers = management
    ? unwrap(await api.GET("/management/login-providers"))
    : managed
      ? unwrap(await api.GET("/tenants/{tenant_id}/realms/{realm_id}/login-providers", { params }))
      : unwrap(await standaloneClient.GET("/realm/{realm_id}/login-providers", { params }));
  const current = providers.find((p) => p.id === action);
  if (action && action !== "new" && !current)
    throw new ApiFailure(404, "NOT_FOUND", "Provider unavailable.");
  let message: string | undefined;
  if (request.method === "POST") {
    if (!action) return new Response("Method not allowed", { status: 405 });
    const form = await request.formData();
    const input = z
      .object({
        name: z.string().trim().min(1).max(120),
        kind: z.enum(["google", "microsoft", "custom"]),
        issuer: z.url().max(2048),
        client_id: z.string().min(1).max(512),
        client_secret: z.string().max(8192),
        expected_revision: z.coerce.number().int().nonnegative().safe(),
      })
      .safeParse({
        name: field(form, "name"),
        kind: current?.kind ?? field(form, "kind"),
        issuer: current?.issuer ?? field(form, "issuer"),
        client_id: current?.client_id ?? field(form, "client_id"),
        client_secret: field(form, "client_secret"),
        expected_revision: field(form, "expected_revision") || "0",
      });
    if (!input.success) message = "Check the provider details and try again.";
    else {
      const body: components["schemas"]["ProviderInput"] = {
        ...input.data,
        client_secret: input.data.client_secret || null,
        expected_revision: current ? input.data.expected_revision : null,
        enabled: form.has("enabled"),
        allow_signup: form.has("allow_signup"),
      };
      try {
        if (management) {
          if (current)
            unwrap(await api.PATCH("/management/login-providers/{provider_id}", { params, body }));
          else unwrap(await api.POST("/management/login-providers", { body }));
        } else if (managed) {
          if (current)
            unwrap(
              await api.PATCH(
                "/tenants/{tenant_id}/realms/{realm_id}/login-providers/{provider_id}",
                { params, body },
              ),
            );
          else
            unwrap(
              await api.POST("/tenants/{tenant_id}/realms/{realm_id}/login-providers", {
                params,
                body,
              }),
            );
        } else {
          if (current)
            unwrap(
              await standaloneClient.PATCH("/realm/{realm_id}/login-providers/{provider_id}", {
                params,
                body,
              }),
            );
          else
            unwrap(
              await standaloneClient.POST("/realm/{realm_id}/login-providers", { params, body }),
            );
        }
        return redirect(base);
      } catch (error) {
        if (!management && error instanceof ApiFailure && error.status === 503)
          return redirect(`${base}/${action}?error=storage_unavailable`);
        message = error instanceof ApiFailure ? error.message : "Unable to save the provider.";
      }
    }
  }
  if (!management) return redirect(`${base}/${action}?error=save_failed`);
  return documentPage(
    "Sign-in providers",
    <>
      <h1>{management ? "Management sign-in providers" : "Realm sign-in providers"}</h1>
      <p>
        Register this callback with your provider:{" "}
        <code>
          {config.publicOrigin}/auth/federation/{management ? "management" : `realm/${realm_id}`}
          /callback
        </code>
      </p>
      {message && <p role="alert">{message}</p>}
      {!action ? (
        <>
          <ul>
            {providers.map((p) => (
              <li key={p.id}>
                <a href={`${base}/${p.id}`}>{p.name}</a> — {p.enabled ? "Enabled" : "Disabled"}
              </li>
            ))}
          </ul>
          <a href={`${base}/new`}>Add provider</a>
        </>
      ) : (
        <form method="post">
          <input type="hidden" name="expected_revision" value={current?.revision ?? 0} />
          <Field>
            <FieldLabel htmlFor="provider-name">Name</FieldLabel>
            <Input
              id="provider-name"
              name="name"
              defaultValue={current?.name}
              maxLength={120}
              required
            />
          </Field>
          {current ? (
            <p>Provider type: {current.kind}</p>
          ) : (
            <fieldset>
              <legend>Provider type</legend>
              {["google", "microsoft", "custom"].map((kind) => (
                <Field key={kind}>
                  <FieldLabel htmlFor={`kind-${kind}`}>{kind}</FieldLabel>
                  <Input
                    id={`kind-${kind}`}
                    type="radio"
                    name="kind"
                    value={kind}
                    defaultChecked={kind === "custom"}
                  />
                </Field>
              ))}
            </fieldset>
          )}
          <Field>
            <FieldLabel htmlFor="provider-issuer">Issuer URL</FieldLabel>
            <Input
              id="provider-issuer"
              name="issuer"
              type="url"
              defaultValue={current?.issuer}
              readOnly={Boolean(current)}
              required
              maxLength={2048}
            />
            <FieldDescription>
              HTTPS issuer. Microsoft requires a tenant-specific /v2.0 issuer. Issuer and client ID
              cannot change after creation.
            </FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor="provider-client">Client ID</FieldLabel>
            <Input
              id="provider-client"
              name="client_id"
              defaultValue={current?.client_id}
              readOnly={Boolean(current)}
              required
              maxLength={512}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="provider-secret">Client secret</FieldLabel>
            <Input
              id="provider-secret"
              name="client_secret"
              type="password"
              autoComplete="new-password"
              maxLength={8192}
            />
            <FieldDescription>
              {current
                ? "Leave blank to keep the stored secret."
                : "Optional for public clients. Stored encrypted; never displayed."}
            </FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor="provider-enabled">Enable sign-in</FieldLabel>
            <Input
              id="provider-enabled"
              name="enabled"
              type="checkbox"
              defaultChecked={current?.enabled}
            />
            <FieldDescription>
              Disabling a provider revokes sessions authenticated through it.
            </FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor="provider-signup">Allow new accounts</FieldLabel>
            <Input
              id="provider-signup"
              name="allow_signup"
              type="checkbox"
              defaultChecked={current?.allow_signup}
            />
            <FieldDescription>
              Requires a verified email. Existing accounts must explicitly link their identity.
            </FieldDescription>
          </Field>
          <Button type="submit">Save provider</Button>
          <a href={base}>Cancel</a>
        </form>
      )}
      <a href="/console">Return to console</a>
    </>,
  );
}
