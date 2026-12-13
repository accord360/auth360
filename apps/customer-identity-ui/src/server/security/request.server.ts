import { currentLocale, msg } from "@auth360/ui-localization";
import { localePreference } from "@auth360/ui-localization/server";
import { passkeyRoute } from "../passkeys.server";
import { createElement } from "react";
import { assetResponse } from "../assets.server";
import {
  favicon,
  modes,
  palettes,
  readAppearance,
  appearanceCookieName,
} from "@auth360/identity-core-ui/lib/theme";
import { formText, operations } from "../../lib/operations";
import { readConfig } from "../config/config.server";
import { nativeRoute, redirect, browser } from "../hosted.server";
import { connectionRoute } from "../connections.server";
import { externalRoute } from "../external.server";
import { ApiError, errorMessage } from "../api/client.server";
import { documentFor } from "../../features/hosted/document";
import { cookie, session, sameSecret, setCookie, mountedCookies } from "./cookies.server";
export async function secureRequest(
  request: Request,
  next: (request: Request) => Response | Promise<Response>,
): Promise<Response> {
  let response: Response;
  let mount = "";
  let administrator = false;
  try {
    const config = readConfig(),
      url = new URL(request.url);
    mount = config.basePath ?? "";
    const publicUrl = request.url;
    if (mount && url.pathname !== "/health/live" && url.pathname !== "/health/ready") {
      if (url.pathname !== mount && !url.pathname.startsWith(mount + "/"))
        return new Response(msg("notFound"), { status: 404 });
      url.pathname = url.pathname.slice(mount.length) || "/";
      request = new Request(url, request);
    }
    administrator =
      url.pathname.startsWith("/admin/") ||
      (url.pathname.startsWith("/native/") &&
        operations.some(
          (operation) =>
            operation.id === url.pathname.slice("/native/".length) &&
            operation.path.startsWith("/v1/admin/"),
        ));
    const asset = await assetResponse(url.pathname, request.method);
    if (asset) return asset;
    if (mount) {
      const incoming = new Headers(request.headers);
      incoming.set("cookie", mountedCookies(incoming.get("cookie") ?? "", config));
      request = new Request(request.url, {
        method: request.method,
        headers: incoming,
        body: request.body,
        signal: request.signal,
        duplex: "half",
      } as RequestInit);
    }
    const binding = browser(request, config),
      headers = new Headers(request.headers);
    const prior = (headers.get("cookie") ?? "")
      .split(";")
      .map((v) => v.trim())
      .filter((v) => v && !v.startsWith("customer_ui_browser="));
    headers.set(
      "cookie",
      [
        ...prior,
        "customer_ui_browser=" + binding.header.split(";")[0].split("=").slice(1).join("="),
      ].join("; "),
    );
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
    if (url.pathname === "/locale")
      response = (await localePreference(request)) ?? new Response(null, { status: 404 });
    else if (url.pathname === "/health/live") response = new Response("alive");
    else if (url.pathname === "/health/ready") {
      const upstream = await fetch(`${config.apiUrl}/health/ready`, {
        signal: AbortSignal.timeout(2000),
        redirect: "manual",
      });
      response = new Response(upstream.ok ? "ready" : "unavailable", {
        status: upstream.ok ? 200 : 503,
      });
    } else if (url.pathname === "/appearance") {
      // Public preference only. The console's contextual /theme form stays session-bound.
      if (request.method !== "POST") throw new ApiError(405);
      const form = await request.formData();
      const mode = formText(form, "mode"),
        palette = formText(form, "palette");
      if (!modes.some((value) => value === mode) || !palettes.some((value) => value === palette))
        throw new ApiError(400);
      response =
        request.headers.get("X-Appearance") === "inline"
          ? new Response(null, { status: 204 })
          : redirect("/");
      response.headers.append(
        "Set-Cookie",
        setCookie(config, appearanceCookieName, `${mode}.${palette}`, 31536000),
      );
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
      const submittedReturn = formText(form, "return_to") || fallback;
      const returnTo =
        mount && submittedReturn.startsWith(mount + "/")
          ? submittedReturn.slice(mount.length)
          : submittedReturn;
      const destination = new URL(returnTo, config.origin);
      const prefix = ctx === "admin" ? "/admin/" : `/identity-directories/${ctx}/`;
      if (
        returnTo.length > 2048 ||
        destination.origin !== config.origin ||
        !destination.pathname.startsWith(prefix)
      )
        throw new ApiError(400);
      response =
        request.headers.get("X-Appearance") === "inline"
          ? new Response(null, { status: 204 })
          : redirect(destination.pathname + destination.search);
      response.headers.append(
        "Set-Cookie",
        setCookie(config, appearanceCookieName, `${mode}.${palette}`, 31536000),
      );
    } else
      response =
        (await passkeyRoute(request, config)) ??
        (await connectionRoute(request, config)) ??
        (await externalRoute(request, config)) ??
        (await nativeRoute(request, config)) ??
        (await next(new Request(publicUrl, request)));
    const location = response.headers.get("location");
    if (
      mount &&
      location?.startsWith("/") &&
      !location.startsWith("//") &&
      location !== mount &&
      !location.startsWith(mount + "/")
    )
      response.headers.set("location", mount + location);
    response.headers.append("Set-Cookie", browser(request, config).header);
  } catch (error) {
    const status = error instanceof ApiError ? error.status : 503;
    const document = documentFor({ audience: administrator ? "administrator" : "customer" });
    const message = administrator
      ? errorMessage(status)
      : status === 503
        ? msg("signInIsTemporarilyUnavailablePleaseTryAgain")
        : status === 404
          ? msg("pageIsUnavailableStartAgainUsingYourApplication")
          : errorMessage(status);
    response = document(
      msg("unableToCompleteRequest"),
      createElement("p", { role: "alert" }, message),
      status,
    );
  }
  const theme = readAppearance((name) => cookie(request, name));
  if (response.headers.get("content-type")?.includes("text/html")) {
    const { mode, palette } = theme;
    const html = (await response.text()).replace(
      /\b(href|src|action)="(\/(?!\/)[^"]*)"/g,
      (attribute, name, path) =>
        mount && !path.startsWith(mount + "/") ? `${name}="${mount}${path}"` : attribute,
    );
    response = new Response(
      html
        .replace(
          /(<link\b[^>]*\brel="icon"[^>]*href="[^"]*\/)favicon\.svg"/,
          `$1${favicon(mode).slice(1)}"`,
        )
        .replace(
          /<html\b[^>]*>/,
          `<html lang="${currentLocale()}" data-theme="${mode}" data-palette="${palette}">`,
        ),
      { status: response.status, headers: response.headers },
    );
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
