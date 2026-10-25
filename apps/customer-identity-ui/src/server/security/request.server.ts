import { modes, palettes, parseAppearance } from "@auth360/identity-core-ui/lib/theme";
import { formText } from "../../lib/operations";
import { readConfig } from "../config/config.server";
import { nativeRoute, redirect, browser } from "../hosted.server";
import { connectionRoute } from "../connections.server";
import { externalRoute } from "../external.server";
import { ApiError, errorMessage } from "../api/client.server";
import { document } from "../../features/hosted/document";
import { cookie, session, sameSecret, setCookie } from "./cookies.server";
export async function secureRequest(
  request: Request,
  next: (request: Request) => Response | Promise<Response>,
): Promise<Response> {
  let response: Response;
  try {
    const config = readConfig(),
      url = new URL(request.url);
    const binding = browser(request, config),
      headers = new Headers(request.headers);
    const prior = (headers.get("cookie") ?? "")
      .split(";")
      .map((v) => v.trim())
      .filter((v) => v && !v.startsWith("customer_ui_browser="));
    headers.set("cookie", [...prior, binding.header.split(";")[0]].join("; "));
    const init: RequestInit & { duplex?: "half" } = {
      method: request.method,
      headers,
      signal: request.signal,
    };
    if (request.body) {
      init.body = request.body;
      init.duplex = "half";
    }
    request = new Request(request.url, init);
    if (["POST", "PUT", "PATCH", "DELETE"].includes(request.method)) {
      const origin = request.headers.get("origin"),
        site = request.headers.get("sec-fetch-site");
      if (
        site === "cross-site" ||
        (origin !== config.origin && !(site === "same-origin" && (!origin || origin === "null")))
      )
        throw new ApiError(403);
      if (request.body) {
        const reader = request.body.getReader(),
          chunks: Uint8Array[] = [];
        let size = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.length;
          if (size > 65536) {
            await reader.cancel();
            throw new ApiError(413);
          }
          chunks.push(value);
        }
        request = new Request(request.url, {
          method: request.method,
          headers: request.headers,
          body: Buffer.concat(chunks),
        });
      }
    }
    if (url.pathname === "/health/live") response = new Response("alive");
    else if (url.pathname === "/health/ready") {
      const upstream = await fetch(`${config.apiUrl}/health/ready`, {
        signal: AbortSignal.timeout(2000),
        redirect: "manual",
      });
      response = new Response(upstream.ok ? "ready" : "unavailable", {
        status: upstream.ok ? 200 : 503,
      });
    } else if (url.pathname === "/theme") {
      if (request.method !== "POST") throw new ApiError(405);
      const form = await request.formData(),
        ctx = formText(form, "context"),
        current = session(request, config, ctx === "admin" ? undefined : ctx);
      if (!current || !sameSecret(formText(form, "_csrf"), current.csrf)) throw new ApiError(403);
      const mode = formText(form, "mode"),
        palette = formText(form, "palette");
      if (!modes.some((value) => value === mode) || !palettes.some((value) => value === palette))
        throw new ApiError(400);
      const fallback = ctx === "admin" ? "/admin/account" : `/identity-directories/${ctx}/account`;
      const returnTo = formText(form, "return_to") || fallback;
      const destination = new URL(returnTo, config.origin);
      const prefix = ctx === "admin" ? "/admin/" : `/identity-directories/${ctx}/`;
      if (
        returnTo.length > 2048 ||
        destination.origin !== config.origin ||
        !destination.pathname.startsWith(prefix)
      )
        throw new ApiError(400);
      response = redirect(destination.pathname + destination.search);
      response.headers.append(
        "Set-Cookie",
        setCookie(config, "customer_ui_theme", `${mode}.${palette}`, 31536000),
      );
    } else
      response =
        (await connectionRoute(request, config)) ??
        (await externalRoute(request, config)) ??
        (await nativeRoute(request, config)) ??
        (await next(request));
    response.headers.append("Set-Cookie", browser(request, config).header);
    const theme = parseAppearance(cookie(request, "customer_ui_theme"));
    if (response.headers.get("content-type")?.includes("text/html")) {
      const { mode, palette } = theme;
      const html = await response.text();
      response = new Response(
        html.replace(
          /<html\b[^>]*>/,
          `<html lang="en" data-theme="${mode}" data-palette="${palette}">`,
        ),
        { status: response.status, headers: response.headers },
      );
    }
  } catch (error) {
    const status = error instanceof ApiError ? error.status : 503;
    response = document("Unable to complete request", errorMessage(status), status);
  }
  response = new Response(response.body, { status: response.status, headers: response.headers });
  for (const [k, v] of Object.entries({
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  }))
    response.headers.set(k, v);
  if (!response.headers.has("Content-Security-Policy"))
    response.headers.set(
      "Content-Security-Policy",
      "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
    );
  return response;
}
