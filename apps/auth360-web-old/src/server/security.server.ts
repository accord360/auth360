import { federationRoute } from "./federation.server";
import { custodyRoute } from "./custody.server";
import { randomUUID } from "node:crypto";
import { readConfig, type WebConfig } from "./config.server";
import { ApiFailure } from "./http.server";
import { authRoute, HOSTED_CONSENT_FORM_ACTION } from "./auth.server";

const MAX_BODY = 1024 * 1024;
const MUTATIONS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export async function secureRequest(
  request: Request,
  next: (request: Request) => Response | Promise<Response>,
): Promise<Response> {
  const suppliedId = request.headers.get("X-Request-ID") ?? "";
  const requestId =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(suppliedId)
      ? suppliedId
      : randomUUID();
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("X-Request-ID", requestId);
  let response: Response;
  try {
    // Nitro's development request can be a proxy around a native Request.
    // Passing that object to Undici's constructor accesses private slots on
    // the proxy. Read the public properties and construct from the URL instead.
    const init: RequestInit & { duplex?: "half" } = {
      method: request.method,
      headers: requestHeaders,
      signal: request.signal,
    };
    if (request.body) {
      init.body = request.body;
      init.duplex = "half";
    }
    request = new Request(request.url, init);
    const config: WebConfig = { ...readConfig(), requestId };
    if (MUTATIONS.has(request.method)) {
      const site = request.headers.get("sec-fetch-site");
      const origin = request.headers.get("origin");
      const requestUrl = new URL(request.url);
      const localOrigin =
        config.local && ["localhost", "127.0.0.1", "[::1]"].includes(requestUrl.hostname)
          ? requestUrl.origin
          : undefined;
      // Chromium can send Origin: null for same-origin form navigation from a
      // no-referrer document. Fetch Metadata still establishes same-origin.
      const sameOriginForm = site === "same-origin" && (!origin || origin === "null");
      const trustedOrigin =
        origin === config.publicOrigin || Boolean(localOrigin && origin === localOrigin);
      if (site === "cross-site" || (!sameOriginForm && !trustedOrigin)) {
        throw new ApiFailure(403, "FORBIDDEN", "Forbidden");
      }
      if (request.body) {
        const reader = request.body.getReader();
        const parts: Uint8Array[] = [];
        let size = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > MAX_BODY) {
            await reader.cancel();
            throw new ApiFailure(413, "BODY_TOO_LARGE", "Request body is too large.");
          }
          parts.push(value);
        }
        request = new Request(request.url, {
          method: request.method,
          headers: request.headers,
          body: Buffer.concat(parts),
          signal: request.signal,
        });
      }
    }
    const path = new URL(request.url).pathname;
    if (path === "/health" && request.method === "GET") {
      response = new Response("ok");
    } else if (path === "/ready" && request.method === "GET") {
      const upstream = await fetch(`${config.apiUrl}/ready`, {
        signal: AbortSignal.timeout(3000),
        redirect: "manual",
        headers: { "X-Request-ID": requestId },
      });
      response = new Response(upstream.ok ? "ready" : "API is not ready", {
        status: upstream.ok ? 200 : 503,
      });
    } else {
      response =
        (await authRoute(request, config)) ??
        (await custodyRoute(request, config)) ??
        (await federationRoute(request, config)) ??
        (await next(request));
    }
  } catch (error) {
    response = new Response(
      error instanceof ApiFailure ? error.message : "Auth360 is temporarily unavailable.",
      { status: error instanceof ApiFailure ? error.status : 503 },
    );
  }
  // Clone headers because framework redirects may return immutable responses.
  response = new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
  const headers = response.headers;
  headers.set("X-Request-ID", requestId);
  headers.set("Cache-Control", "no-store");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  const formAction =
    headers.get("Content-Security-Policy") === HOSTED_CONSENT_FORM_ACTION
      ? HOSTED_CONSENT_FORM_ACTION
      : "form-action 'self'";
  headers.set(
    "Content-Security-Policy",
    `default-src 'self'; base-uri 'none'; frame-ancestors 'none'; ${formAction}; object-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'`,
  );
  return response;
}
