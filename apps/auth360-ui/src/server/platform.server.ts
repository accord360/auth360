import { msg } from "@auth360/ui-localization";
import { localePreference } from "@auth360/ui-localization/server";
import { statusPage } from "./status.server";
import { logoutPage } from "./logout.server";
import type { components } from "@auth360/platform-api-client";
import { readFileSync } from "node:fs";
import { administratorBase, handoffPage } from "./handoff.server";
import { invitationPage } from "./invitation.server";
import {
  parseAppearance,
  readAppearance,
  appearanceCookieName,
} from "@auth360/identity-core-ui/lib/theme";
const sessionCookie = "auth360_platform_session";
const bindingCookie = "auth360_platform_login";
const invitationCookie = "auth360_platform_invitation";
function setting(name: string): string {
  if (process.env[name] && process.env[`${name}_FILE`])
    throw new Error(msg("conflictingPlatformConfiguration"));
  return process.env[`${name}_FILE`]
    ? readFileSync(process.env[`${name}_FILE`]!, "utf8").trim()
    : (process.env[name] ?? "");
}
function config() {
  const origin = new URL(process.env.AUTH360_PLATFORM_UI_ORIGIN ?? "http://localhost:3000");
  const api = new URL(process.env.AUTH360_PLATFORM_API_URL ?? "http://localhost:3001");
  const local = process.env.AUTH360_PLATFORM_UI_ENVIRONMENT === "local";
  for (const value of [origin, api]) {
    if (
      !["http:", "https:"].includes(value.protocol) ||
      value.username ||
      value.password ||
      value.search ||
      value.hash ||
      value.pathname !== "/"
    )
      throw new Error(msg("invalidPlatformOrigin"));
  }
  if (
    origin.protocol !== "https:" &&
    !(local && ["localhost", "127.0.0.1"].includes(origin.hostname))
  )
    throw new Error(msg("securePlatformOriginRequired"));
  const key = setting("AUTH360_PLATFORM_BFF_KEYS").split(",")[0];
  if (key.length < 43 || key.length > 256) throw new Error(msg("platformBffKeyRequired"));
  return { origin: origin.origin, api: api.origin, key, secure: origin.protocol === "https:" };
}
function cookie(request: Request, name: string): string | undefined {
  if ([sessionCookie, bindingCookie, invitationCookie].includes(name) && config().secure)
    name = "__Host-" + name;
  const found = (request.headers.get("cookie") ?? "")
    .split(";")
    .map((s) => s.trim())
    .filter((s) => s.startsWith(name + "="));
  if (found.length !== 1) return undefined;
  const value = found[0].slice(name.length + 1);
  return /^[A-Za-z0-9_.-]{1,4096}$/.test(value) ? value : undefined;
}
export function appearance(request: Request) {
  return readAppearance((name) => cookie(request, name));
}
function setCookie(name: string, value: string, age: number, path = "/") {
  const secure = config().secure;
  if (secure && [sessionCookie, bindingCookie, invitationCookie].includes(name)) {
    name = "__Host-" + name;
    path = "/";
  }
  return `${name}=${value}; Path=${path}; Max-Age=${age}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
}
export async function api(request: Request, path: string, body?: unknown) {
  const c = config();
  const headers = new Headers({ "x-auth360-bff-key": c.key, "content-type": "application/json" });
  const session = cookie(request, sessionCookie);
  if (session) headers.set("x-auth360-session", session);
  const response = await fetch(c.api + path, {
    method: body === undefined ? "GET" : "POST",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: "error",
    signal: AbortSignal.timeout(15000),
    cache: "no-store",
  });
  const reader = response.body?.getReader();
  let text = "",
    size = 0;
  const decoder = new TextDecoder();
  if (reader)
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 131072) {
        await reader.cancel();
        throw new Error(msg("platformResponseTooLarge"));
      }
      text += decoder.decode(value, { stream: true });
    }
  text += decoder.decode();
  return { status: response.status, value: text ? JSON.parse(text) : null };
}
// Read only the authorized workspace projection; never derive product addresses
// from form fields, request hostnames, or caller-supplied redirect parameters.
async function handoffAdministratorUrl(request: Request, workspace: string, deployment: string) {
  let after: string | undefined;
  const seen = new Set<string>();
  for (;;) {
    const result = await api(
      request,
      `/v1/workspaces/${workspace}/deployments${after ? `?after=${after}` : ""}`,
    );
    if (result.status !== 200) return undefined;
    const item = (result.value.items as components["schemas"]["Deployment"][]).find(
      (item) => item.id === deployment,
    );
    if (item)
      return item.product === "customer-identity"
        ? administratorBase(item.ui_origin, item.ui_base_path)
        : undefined;
    const next = result.value.next_cursor;
    if (typeof next !== "string" || !/^[0-9a-f-]{36}$/.test(next) || seen.has(next))
      return undefined;
    seen.add(next);
    after = next;
  }
}
export type Workspace = components["schemas"]["Workspace"];
export async function loadMe(
  request: Request,
  after?: string,
): Promise<{
  workspaces: Workspace[];
  signedIn: boolean;
  unavailable: boolean;
  nextCursor?: string | null;
}> {
  if (!cookie(request, sessionCookie))
    return { workspaces: [], signedIn: false, unavailable: false };
  try {
    const result = await api(
      request,
      `/v1/me${after ? `?after=${encodeURIComponent(after)}` : ""}`,
    );
    if (result.status === 401) return { workspaces: [], signedIn: false, unavailable: false };
    if (result.status !== 200) throw new Error(msg("unavailable"));
    return {
      workspaces: result.value.workspaces,
      signedIn: true,
      unavailable: false,
      nextCursor: result.value.next_cursor,
    };
  } catch {
    return { workspaces: [], signedIn: false, unavailable: true };
  }
}
/** Public landing exposes only current session status, never workspace data. */
export async function landingSession(request: Request): Promise<{ signedIn: boolean }> {
  const me = await loadMe(request);
  return { signedIn: me.signedIn && !me.unavailable };
}
function redirect(path: string, cookies: string[] = []) {
  const headers = new Headers({ location: path });
  for (const value of cookies) headers.append("set-cookie", value);
  return new Response(null, { status: 303, headers });
}
/** Bound every mutation before native routes or server functions consume it. */
async function boundedMutation(request: Request): Promise<Request> {
  if (!request.body) return request;
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let expired = false;
  const deadline = setTimeout(() => {
    expired = true;
    void reader.cancel().catch(() => undefined);
  }, 10000);
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (expired) throw new Error(msg("requestBodyTimedOut"));
      if (done) break;
      size += value.length;
      if (size > 65536) {
        void reader.cancel().catch(() => undefined);
        throw new RangeError(msg("requestBodyTooLarge"));
      }
      chunks.push(value);
    }
    return new Request(request.url, {
      method: request.method,
      headers: request.headers,
      body: Buffer.concat(chunks),
      signal: request.signal,
    });
  } finally {
    clearTimeout(deadline);
    reader.releaseLock();
  }
}
export async function secureRequest(
  request: Request,
  next: (request: Request) => Response | Promise<Response>,
) {
  let response: Response;
  try {
    const c = config(),
      url = new URL(request.url);
    // Kubelet probes address the pod over HTTP rather than the public HTTPS origin.
    // Only exact, read-only health routes are exempt from the browser origin gate.
    const healthProbe =
      request.method === "GET" &&
      !url.search &&
      ["/health/live", "/health/ready"].includes(url.pathname);
    // Enable only behind an ingress that overwrites X-Forwarded-Proto and whose
    // network policy prevents direct public access to this HTTP listener.
    if (
      !healthProbe &&
      process.env.AUTH360_PLATFORM_UI_TRUST_PROXY === "true" &&
      url.protocol === "http:" &&
      url.host === new URL(c.origin).host &&
      c.secure &&
      request.headers.get("x-forwarded-proto") === "https"
    ) {
      url.protocol = "https:";
      request = new Request(url, request);
    }
    if (!healthProbe && url.origin !== c.origin) return statusResponse(request, 400);
    if (
      !["GET", "HEAD"].includes(request.method) &&
      (request.headers.get("origin") !== c.origin ||
        (request.headers.get("sec-fetch-site") &&
          request.headers.get("sec-fetch-site") !== "same-origin"))
    )
      return statusResponse(request, 403);
    if (request.url.length > 8192 || url.search.length > 2049) return statusResponse(request, 414);
    if (!["GET", "HEAD"].includes(request.method)) {
      try {
        request = await boundedMutation(request);
      } catch (error) {
        return statusResponse(request, error instanceof RangeError ? 413 : 408);
      }
    }
    const handoff = url.pathname.match(
      /^\/workspaces\/([0-9a-f-]{36})\/deployments\/([0-9a-f-]{36})\/handoff$/,
    );
    if (url.pathname === "/locale") {
      response = (await localePreference(request)) ?? statusResponse(request, 404);
    } else if (healthProbe && url.pathname === "/health/live") {
      response = new Response("alive");
    } else if (healthProbe && url.pathname === "/health/ready") {
      const ready = await fetch(c.api + "/health/ready", {
        signal: AbortSignal.timeout(3000),
        redirect: "error",
        cache: "no-store",
      });
      response = new Response(ready.ok ? "ready" : "unavailable", { status: ready.ok ? 200 : 503 });
    } else if (url.pathname === "/appearance" && request.method === "POST") {
      const reader = request.body?.getReader();
      let bytes = 0,
        text = "";
      const decoder = new TextDecoder();
      if (reader)
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          bytes += value.length;
          if (bytes > 1024) {
            await reader.cancel();
            throw new Error(msg("bodyTooLarge"));
          }
          text += decoder.decode(value, { stream: true });
        }
      text += decoder.decode();
      const form = new URLSearchParams(text);
      const raw = `${form.get("mode")}.${form.get("palette")}`;
      const value = parseAppearance(raw);
      if (`${value.mode}.${value.palette}` !== raw) throw new Error(msg("invalidAppearance"));
      const referer = request.headers.get("referer");
      const back = referer ? new URL(referer) : null;
      const cookie = setCookie(appearanceCookieName, raw, 31536000);
      response =
        request.headers.get("X-Appearance") === "inline"
          ? new Response(null, { status: 204, headers: { "Set-Cookie": cookie } })
          : redirect(back?.origin === c.origin ? back.pathname : "/", [cookie]);
    } else if (url.pathname === "/auth/logout" && request.method === "GET") {
      response = new Response(logoutPage(appearance(request)), {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    } else if (url.pathname === "/invitations/accept" && ["GET", "POST"].includes(request.method)) {
      const incoming = url.searchParams.get("token");
      if (incoming && request.method === "GET") {
        if (!/^[A-Za-z0-9_.-]{1,4096}$/.test(incoming)) throw new Error(msg("invalidInvitation"));
        response = redirect("/invitations/accept", [setCookie(invitationCookie, incoming, 600)]);
      } else {
        const token = cookie(request, invitationCookie);
        if (!token)
          response = new Response(invitationPage(undefined, appearance(request)), {
            status: 400,
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        else if (!cookie(request, sessionCookie)) response = redirect("/auth/start");
        else {
          const result = await api(
            request,
            request.method === "POST"
              ? "/internal/invitations/accept"
              : "/internal/invitations/preview",
            { token },
          );
          if (result.status === 401) response = redirect("/auth/start");
          else if (result.status === 200 && request.method === "POST")
            response = redirect(`/workspaces/${result.value.workspace_id}`, [
              setCookie(invitationCookie, "", 0),
            ]);
          else if ([200, 403, 409].includes(result.status))
            response = new Response(
              invitationPage(result.status === 200 ? result.value : undefined, appearance(request)),
              { status: result.status, headers: { "content-type": "text/html; charset=utf-8" } },
            );
          else throw new Error(msg("invitationUnavailable"));
        }
      }
    } else if (handoff && request.method === "POST") {
      // Resolve optional navigation before consuming the one-time credential.
      const administratorUrl = await handoffAdministratorUrl(request, handoff[1], handoff[2]).catch(
        () => undefined,
      );
      const result = await api(
        request,
        `/v1/workspaces/${handoff[1]}/deployments/${handoff[2]}/handoff`,
        {},
      );
      if (![200, 409].includes(result.status)) throw new Error(msg("handoffUnavailable"));
      response = new Response(
        handoffPage(
          handoff[1],
          result.status === 200 ? result.value.password : undefined,
          appearance(request),
          administratorUrl,
        ),
        { status: result.status, headers: { "content-type": "text/html; charset=utf-8" } },
      );
    } else if (url.pathname === "/auth/start" && request.method === "GET") {
      const result = await api(request, "/internal/auth/start", { return_path: "/workspaces" });
      if (result.status === 429) return statusResponse(request, 429);
      if (result.status !== 200) throw new Error(msg("unavailable"));
      response = redirect(result.value.authorization_url, [
        setCookie(bindingCookie, result.value.binding, 600, "/auth"),
      ]);
    } else if (
      url.pathname === "/auth/callback" &&
      request.method === "GET" &&
      url.searchParams.get("error") === "access_denied" &&
      url.searchParams.getAll("error").length === 1 &&
      !url.searchParams.has("code")
    ) {
      response = statusResponse(request, 200, true);
      response.headers.append("set-cookie", setCookie(bindingCookie, "", 0, "/auth"));
    } else if (url.pathname === "/auth/callback" && request.method === "GET") {
      const binding = cookie(request, bindingCookie),
        code = url.searchParams.get("code"),
        state = url.searchParams.get("state");
      if (
        !binding ||
        !code ||
        !state ||
        url.searchParams.getAll("code").length !== 1 ||
        url.searchParams.getAll("state").length !== 1
      )
        throw new Error(msg("invalidCallback"));
      const result = await api(request, "/internal/auth/complete", { binding, code, state });
      if (result.status !== 200) throw new Error(msg("authenticationFailed"));
      response = redirect(
        cookie(request, invitationCookie) ? "/invitations/accept" : "/workspaces",
        [
          setCookie(sessionCookie, result.value.session, 28800),
          setCookie(bindingCookie, "", 0, "/auth"),
        ],
      );
    } else if (url.pathname === "/auth/logout" && request.method === "POST") {
      const result = await api(request, "/internal/auth/logout", {});
      if (![204, 401].includes(result.status)) throw new Error(msg("logoutUnavailable"));
      response = redirect("/", [setCookie(sessionCookie, "", 0)]);
    } else response = await next(request);
  } catch {
    response = statusResponse(request, 503);
  }
  response.headers.set("cache-control", "no-store");
  // Keep sensitive callback/link URLs out of referrers, while allowing WebKit
  // to send the same-origin Origin header for native forms on clean pages.
  response.headers.set(
    "referrer-policy",
    new URL(request.url).search ? "no-referrer" : "same-origin",
  );
  response.headers.set("x-content-type-options", "nosniff");
  response.headers.set(
    "content-security-policy",
    "frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
  );
  return response;
}

function statusResponse(request: Request, status: number, cancelled = false) {
  return new Response(statusPage(appearance(request), cancelled), {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
      "content-security-policy": "frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
    },
  });
}
