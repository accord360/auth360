import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
const types: Record<string, string> = {
  js: "text/javascript",
  css: "text/css",
  svg: "image/svg+xml",
  png: "image/png",
  ico: "image/x-icon",
  woff2: "font/woff2",
};
/** Serve the materialized immutable assets, with their actual post-template length. */
export async function assetResponse(path: string, method: string): Promise<Response | undefined> {
  if (
    !process.env.CUSTOMER_UI_ASSET_ROOT ||
    !/^(?:\/assets\/[A-Za-z0-9_.-]+|\/providers\/[A-Za-z0-9_.-]+|\/favicon(?:-dark|-system)?\.svg)$/.test(
      path,
    )
  )
    return;
  if (method !== "GET" && method !== "HEAD") return new Response(null, { status: 405 });
  const type = types[path.split(".").at(-1)!];
  if (!type) return new Response(null, { status: 404 });
  try {
    const bytes = await readFile(resolve(process.env.CUSTOMER_UI_ASSET_ROOT, "." + path));
    return new Response(method === "HEAD" ? null : bytes, {
      headers: {
        "Content-Type": type,
        "Content-Length": String(bytes.length),
        "Cache-Control": path.startsWith("/assets/")
          ? "public, max-age=31536000, immutable"
          : "public, max-age=3600",
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch {
    return new Response(null, { status: 404 });
  }
}
