import { randomBytes, timingSafeEqual } from "node:crypto";
import { renderToStaticMarkup } from "react-dom/server";
import { z } from "zod";
import type { WebConfig } from "./config.server";
import { ApiFailure } from "./http.server";
import { managementApi, unwrap } from "./api.server";
import appCss from "../styles/app.css?url";
import { themeBootstrap } from "../lib/theme";
import { Button } from "@auth360/identity-core-ui/components/button";
import { Input } from "@auth360/identity-core-ui/components/input";
import { Field, FieldLabel, FieldGroup } from "@auth360/identity-core-ui/components/field";

export const SESSION_COOKIE = "auth360_management_session";
export const CSRF_COOKIE = "auth360_management_csrf";
export const HOSTED_CONSENT_FORM_ACTION = "form-action 'self' https: http:";
const secret = (prefix: string) => new RegExp(`^${prefix}\\.[A-Za-z0-9_-]{32,}$`);
export function cookie(request: Request, name: string) {
  return request.headers
    .get("cookie")
    ?.split(";")
    .map((part) => part.trim().split("="))
    .find(([key]) => key === name)?.[1];
}
export function sessionHandle(request: Request) {
  const handle = cookie(request, SESSION_COOKIE);
  if (!handle || !secret("mss").test(handle) || handle.length > 512)
    throw new ApiFailure(401, "UNAUTHORIZED", "Sign in to continue.");
  return handle;
}
export function safeReturnTo(value: string | null): string {
  const target = value ?? "/console";
  const path = target.split(/[?#]/)[0];
  if (
    !target.startsWith("/") ||
    target.startsWith("//") ||
    /[\\\r\n]/.test(target) ||
    (!["/", "/console", "/onboarding", "/tenants", "/realms"].includes(path) &&
      !["/tenants/", "/realm/", "/realms/"].some((prefix) => path.startsWith(prefix)))
  ) {
    throw new ApiFailure(400, "INVALID_RETURN_TARGET", "Invalid return location.");
  }
  return target;
}
function cookieValue(
  config: WebConfig,
  name: string,
  value: string,
  age: number,
  httpOnly: boolean,
) {
  return `${name}=${value}; Path=/; SameSite=Lax; Max-Age=${age}${httpOnly ? "; HttpOnly" : ""}${config.secureCookies ? "; Secure" : ""}`;
}
export function establishSession(
  config: WebConfig,
  handle: string,
  expiresAt: string,
  target: string,
) {
  const seconds = Math.floor((Date.parse(expiresAt) - Date.now()) / 1000);
  if (
    !secret("mss").test(handle) ||
    handle.length > 512 ||
    !Number.isFinite(seconds) ||
    seconds < 1 ||
    seconds > 604800
  ) {
    throw new ApiFailure(502, "INVALID_SESSION", "Unable to establish a session.");
  }
  const response = redirect(target);
  response.headers.append("Set-Cookie", cookieValue(config, SESSION_COOKIE, handle, seconds, true));
  response.headers.append(
    "Set-Cookie",
    cookieValue(
      config,
      CSRF_COOKIE,
      `csrf.${randomBytes(32).toString("base64url")}`,
      seconds,
      false,
    ),
  );
  return response;
}
export function redirect(target: string) {
  return new Response(null, { status: 303, headers: { Location: target } });
}
function loginLocation(target: string, error?: string) {
  const params = new URLSearchParams({ return_to: target });
  if (error) params.set("error", error);
  return `/login?${params}`;
}
export function documentPage(title: string, content: React.ReactNode) {
  return new Response(
    `<!doctype html>${renderToStaticMarkup(
      <html lang="en">
        <head>
          <meta charSet="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <title>{`${title} | Auth360`}</title>
          <link rel="stylesheet" href={appCss} />
          <script dangerouslySetInnerHTML={{ __html: themeBootstrap }} />
        </head>
        <body>
          <main className="mx-auto my-20 grid max-w-md gap-5 rounded-xl border bg-card p-8 [&_form]:grid [&_form]:gap-3 [&_h1]:text-2xl [&_h1]:font-semibold">
            <a href="/" className="flex items-center gap-3 font-bold">
              <img src="/lock.png" width="28" height="28" alt="" />
              Auth360
            </a>
            {content}
          </main>
        </body>
      </html>,
    )}`,
    { headers: { "Content-Type": "text/html; charset=utf-8" } },
  );
}

export async function authRoute(
  request: Request,
  config: WebConfig,
): Promise<Response | undefined> {
  const url = new URL(request.url);
  const path = url.pathname;
  if (path === "/recover" && ["GET", "POST"].includes(request.method)) {
    const form = request.method === "POST" ? await request.formData() : null;
    const raw = form ? form.get("token") : url.searchParams.get("token");
    const token = typeof raw === "string" ? raw : "";
    if (!secret("rcv").test(token) || token.length > 512) return recoveryFailure();
    if (!form) return recoveryDocument(token);
    const password = form.get("password");
    if (typeof password !== "string" || password.length < 12 || password.length > 1024)
      return recoveryDocument(token, "Use a password containing 12–1024 characters.");
    try {
      unwrap(
        await managementApi(config).POST("/realm/recovery/complete", { body: { token, password } }),
      );
      return documentPage(
        "Password Set",
        <>
          <h1>Your Password Has Been Set</h1>
          <p>You can now sign in to the application that sent you here using your new password.</p>
        </>,
      );
    } catch (error) {
      if (error instanceof ApiFailure && error.status < 500) return recoveryFailure();
      return recoveryDocument(token, "Recovery is temporarily unavailable. Try again.");
    }
  }
  if (
    request.method === "POST" &&
    ["/auth/interaction/login", "/auth/interaction/consent"].includes(path)
  ) {
    const form = await request.formData();
    const raw = form.get("interaction");
    const handle = typeof raw === "string" ? raw : "";
    if (!secret("aix").test(handle) || handle.length > 512) return interactionFailure();
    if (path === "/auth/interaction/login") {
      const input = z
        .object({ email: z.email().max(320), password: z.string().min(1).max(1024) })
        .safeParse({ email: form.get("email"), password: form.get("password") });
      if (!input.success) return hostedDocument(config, handle, "Check your email and password.");
      try {
        unwrap(
          await managementApi(config).POST("/oauth/interaction/{handle}/login", {
            params: { path: { handle } },
            body: input.data,
          }),
        );
        return redirect(`/login?interaction=${encodeURIComponent(handle)}`);
      } catch (error) {
        return hostedDocument(
          config,
          handle,
          error instanceof ApiFailure && error.status < 500
            ? "Email or password is incorrect, or this account cannot use the application."
            : "Sign-in is temporarily unavailable. Try again.",
        );
      }
    }
    const approve = form.get("approve");
    if (approve !== "true" && approve !== "false") return interactionFailure();
    try {
      const result = unwrap(
        await managementApi(config).POST("/oauth/interaction/{handle}/consent", {
          params: { path: { handle } },
          body: { approve: approve === "true" },
        }),
      );
      const target = new URL(result.redirect_to);
      if (!["https:", "http:"].includes(target.protocol) || target.username || target.password)
        return interactionFailure();
      return redirect(result.redirect_to);
    } catch {
      return interactionFailure();
    }
  }
  if (request.method === "GET" && path === "/signup") {
    const token = url.searchParams.get("token");
    if (!token) return redirect("/register");
    if (!secret("vfy").test(token) || token.length > 512)
      return redirect("/login?error=verification_link");
    try {
      const established = unwrap(
        await managementApi(config).POST("/signup/verify", { body: { token } }),
      );
      return establishSession(
        config,
        established.session_handle,
        established.session_expires_at,
        "/tenants",
      );
    } catch {
      return redirect("/login?error=verification_link");
    }
  }
  if (request.method === "GET" && path === "/auth/start")
    return redirect(loginLocation(safeReturnTo(url.searchParams.get("return_to"))));
  if (request.method === "GET" && path === "/login") {
    if (url.searchParams.has("interaction"))
      return hostedDocument(config, url.searchParams.get("interaction") ?? "");
    const target = safeReturnTo(url.searchParams.get("return_to"));
    const failed = url.searchParams.has("error");
    return documentPage(
      "Log In",
      <>
        <h1>Log In</h1>
        <p>Sign in with your management User account.</p>
        {failed && <p role="alert">Unable to sign in. Check your credentials or try again.</p>}
        <form method="post" action="/auth/authenticate">
          <input type="hidden" name="return_to" value={target} />
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="email">Email</FieldLabel>
              <Input
                id="email"
                name="email"
                type="email"
                autoComplete="username"
                required
                maxLength={320}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="password">Password</FieldLabel>
              <Input
                id="password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                maxLength={1024}
              />
            </Field>
          </FieldGroup>
          <Button type="submit">Log In</Button>
        </form>
        <p>
          <a href="/auth/federation/management">Sign in with an external provider</a>
          <a href="/register">Create an Account</a>
        </p>
      </>,
    );
  }
  if (request.method === "POST" && path === "/auth/authenticate") {
    const form = await request.formData();
    const rawTarget = form.get("return_to");
    const target = safeReturnTo(typeof rawTarget === "string" ? rawTarget : "/console");
    const input = z
      .object({ email: z.email().max(320), password: z.string().min(1).max(1024) })
      .safeParse({ email: form.get("email"), password: form.get("password") });
    if (!input.success) return redirect(loginLocation(target, "invalid"));
    try {
      const session = unwrap(
        await managementApi(config).POST("/authenticate", { body: input.data }),
      );
      return establishSession(config, session.session_handle, session.session_expires_at, target);
    } catch {
      return redirect(loginLocation(target, "unavailable"));
    }
  }
  if (request.method === "GET" && path === "/logout") {
    const csrf = cookie(request, CSRF_COOKIE);
    if (!csrf || !secret("csrf").test(csrf)) return redirect("/login");
    return documentPage(
      "Log Out",
      <>
        <h1>Log Out</h1>
        <p>End this management session?</p>
        <form method="post" action="/auth/logout">
          <input type="hidden" name="csrf_token" value={csrf} />
          <Button type="submit">Log Out</Button>
        </form>
      </>,
    );
  }
  if (request.method === "POST" && path === "/auth/logout") {
    const form = await request.formData();
    const expected = cookie(request, CSRF_COOKIE);
    const rawCsrf = form.get("csrf_token");
    const actual = typeof rawCsrf === "string" ? rawCsrf : "";
    if (
      !expected ||
      !secret("csrf").test(expected) ||
      expected.length !== actual.length ||
      !timingSafeEqual(Buffer.from(expected), Buffer.from(actual))
    )
      return new Response("Forbidden", { status: 403 });
    unwrap(
      await managementApi(config).POST("/session/logout", {
        body: { session_handle: sessionHandle(request) },
      }),
    );
    const response = redirect("/login");
    response.headers.append("Set-Cookie", cookieValue(config, SESSION_COOKIE, "", 0, true));
    response.headers.append("Set-Cookie", cookieValue(config, CSRF_COOKIE, "", 0, false));
    return response;
  }
}

async function hostedDocument(
  config: WebConfig,
  handle: string,
  message?: string,
): Promise<Response> {
  if (!secret("aix").test(handle) || handle.length > 512) return interactionFailure();
  try {
    const view = unwrap(
      await managementApi(config).GET("/oauth/interaction/{handle}", {
        params: { path: { handle } },
      }),
    );
    if (view.stage === "awaiting_login")
      return documentPage(
        "Continue to Application",
        <>
          <h1>Sign In to Continue</h1>
          <a
            href={`/auth/federation/realm/${view.realm_id}?interaction=${encodeURIComponent(handle)}`}
          >
            Sign in with an external provider
          </a>
          <p>{view.client_name} is requesting access to your Realm account.</p>
          {message && <p role="alert">{message}</p>}
          <form method="post" action="/auth/interaction/login">
            <input type="hidden" name="interaction" value={handle} />
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="realm-login-email">Email</FieldLabel>
                <Input
                  id="realm-login-email"
                  name="email"
                  type="email"
                  autoComplete="username"
                  required
                  maxLength={320}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="realm-login-password">Password</FieldLabel>
                <Input
                  id="realm-login-password"
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  required
                  maxLength={1024}
                />
              </Field>
            </FieldGroup>
            <Button type="submit">Continue</Button>
          </form>
        </>,
      );
    if (view.stage === "awaiting_consent") {
      const page = documentPage(
        "Review Application Access",
        <>
          <h1>Review Access</h1>
          {view.password_setup_recommended && (
            <p role="status">
              You can add a password in{" "}
              <a href={`/account/realm/${view.realm_id}/security`}>account security</a>.
            </p>
          )}
          <p>{view.client_name} is requesting:</p>
          <ul className="space-y-3">
            {view.scopes.map((scope) => (
              <li key={scope.name}>
                <strong>{scope.name}</strong> — {scope.description}
              </li>
            ))}
          </ul>
          <form method="post" action="/auth/interaction/consent">
            <input type="hidden" name="interaction" value={handle} />
            <Button type="submit" name="approve" value="true">
              Allow
            </Button>
            <Button type="submit" variant="outline" name="approve" value="false">
              Deny
            </Button>
          </form>
        </>,
      );
      // Chromium applies form-action to the final redirect as well as the POST.
      // This credential-free document must permit the API-bound application
      // callback. Login/recovery documents retain the strict self-only policy.
      page.headers.set("Content-Security-Policy", HOSTED_CONSENT_FORM_ACTION);
      return page;
    }
    return interactionFailure();
  } catch {
    return interactionFailure();
  }
}
function interactionFailure() {
  const page = documentPage(
    "Interaction Unavailable",
    <>
      <h1>This Sign-In Request Is Unavailable</h1>
      <p>Return to your application and start a new sign-in request.</p>
    </>,
  );
  return new Response(page.body, { status: 404, headers: page.headers });
}

function recoveryFailure() {
  return documentPage(
    "Recovery Link Unavailable",
    <>
      <h1>This Recovery Link Is No Longer Usable</h1>
      <p>
        It may have already been used, or it may have expired. Ask an administrator to send a new
        link.
      </p>
    </>,
  );
}
function recoveryDocument(token: string, message?: string) {
  return documentPage(
    "Set a New Password",
    <>
      <h1>Set a New Password</h1>
      <p>Choose your own password to activate or recover your application identity.</p>
      {message && <p role="alert">{message}</p>}
      <form method="post" action="/recover">
        <input type="hidden" name="token" value={token} />
        <Field>
          <FieldLabel htmlFor="recovery-password">New Password</FieldLabel>
          <Input
            id="recovery-password"
            name="password"
            type="password"
            autoComplete="new-password"
            required
            minLength={12}
            maxLength={1024}
          />
        </Field>
        <Button type="submit">Set Password</Button>
      </form>
    </>,
  );
}
