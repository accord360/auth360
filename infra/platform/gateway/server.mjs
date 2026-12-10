import http from "node:http";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const uuid = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
const route = new RegExp(`^/customer-identity/(${uuid})(/|$)`);
const hop = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "forwarded",
]);
export function targetFor(path, inventory) {
  const match = route.exec(path.split("?")[0]);
  if (!match)
    return path.startsWith("/customer-identity") || path.startsWith("/workforce-identity")
      ? undefined
      : { host: "platform-ui", port: 3000 };
  const id = match[1];
  if (!inventory.includes(id)) return undefined;
  return {
    host: `customer-${id}-ui`,
    port: 3012,
    mount: `/customer-identity/${id}`,
  };
}
export function productCookies(value = "") {
  return value
    .split(";")
    .map((v) => v.trim())
    .filter((v) =>
      /^(?:customer_ui_[a-zA-Z0-9_-]+|customer_(?:external|connection|flow|proof|return|interaction|passkey)[a-zA-Z0-9_-]*|auth360_(?:appearance|locale))=/.test(
        v,
      ),
    )
    .join("; ");
}
export function createGateway({
  loadInventory,
  origin = "http://localhost:3000",
  resolve = targetFor,
} = {}) {
  const canonical = new URL(origin);
  const server = http.createServer(async (request, response) => {
    const fail = (status) => {
      if (response.headersSent) {
        response.destroy();
        return;
      }
      response.writeHead(status, {
        "Content-Type": "text/plain",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
      response.end(status === 404 ? "Product unavailable" : "Service temporarily unavailable");
    };
    if (request.url === "/gateway/health/live") {
      response.end("alive");
      return;
    }
    if (
      request.headers.host !== canonical.host ||
      !request.url.startsWith("/") ||
      request.url.startsWith("//") ||
      /%2f|%5c|\\/i.test(request.url.split("?")[0])
    ) {
      fail(400);
      return;
    }
    let target;
    try {
      target = resolve(request.url, await loadInventory());
    } catch {
      fail(503);
      return;
    }
    if (!target) {
      fail(404);
      return;
    }
    const headers = {};
    for (const [key, value] of Object.entries(request.headers)) {
      if (
        hop.has(key) ||
        key.startsWith("x-forwarded-") ||
        (target.mount && (key === "authorization" || key.startsWith("x-auth360-")))
      )
        continue;
      headers[key] = key === "cookie" && target.mount ? productCookies(value) : value;
    }
    headers.host = canonical.host;
    // Every upstream performs its own origin, CSRF and product authorization checks.
    const upstream = http.request(
      {
        hostname: target.host,
        port: target.port,
        path: request.url,
        method: request.method,
        headers,
        timeout: 15000,
      },
      (incoming) => {
        if (response.headersSent || response.destroyed) {
          incoming.destroy();
          return;
        }
        const outgoing = {};
        for (const [key, value] of Object.entries(incoming.headers)) {
          if (hop.has(key)) continue;
          if (key === "set-cookie" && target.mount) {
            outgoing[key] = value.filter((cookie) => {
              const name = cookie.split("=")[0];
              if (name === "auth360_appearance" || name === "auth360_locale")
                return /; Path=\/(?:;|$)/i.test(cookie) && !/;\s*Domain=/i.test(cookie);
              return (
                productCookies(cookie.split(";")[0]) &&
                cookie.includes(`; Path=${target.mount}/`) &&
                !/;\s*Domain=/i.test(cookie)
              );
            });
          } else outgoing[key] = value;
        }
        response.writeHead(incoming.statusCode, outgoing);
        incoming.pipe(response);
        incoming.on("error", () => response.destroy());
      },
    );
    let size = 0;
    request.on("data", (chunk) => {
      size += chunk.length;
      if (size > 65536) {
        upstream.destroy();
        fail(413);
      }
    });
    request.on("aborted", () => upstream.destroy());
    response.on("close", () => upstream.destroy());
    upstream.on("timeout", () => upstream.destroy());
    upstream.on("error", () => fail(503));
    request.pipe(upstream);
  });
  server.requestTimeout = 30000;
  server.headersTimeout = 10000;
  server.maxHeadersCount = 100;
  server.on("upgrade", (_request, socket) => socket.destroy());
  return server;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  createGateway({
    origin: process.env.AUTH360_PUBLIC_ORIGIN || "http://localhost:3000",
    loadInventory: async () => {
      const data = JSON.parse(await readFile("/routes/routes.json", "utf8"));
      if (
        !Array.isArray(data.deployments) ||
        data.deployments.some((id) => !new RegExp(`^${uuid}$`).test(id))
      )
        throw new Error("Invalid routing inventory");
      return data.deployments;
    },
  }).listen(3000, "0.0.0.0");
}
