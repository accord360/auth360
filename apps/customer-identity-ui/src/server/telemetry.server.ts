import { msg } from "@auth360/ui-localization";
import { AsyncLocalStorage } from "node:async_hooks";
import { randomBytes } from "node:crypto";
interface Trace {
  traceId: string;
  spanId: string;
}
interface Span {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: { key: string; value: { stringValue?: string; intValue?: string } }[];
  status: { code: number };
}
const context = new AsyncLocalStorage<Trace>();
const queue: Span[] = [];
let flushing = false;
function endpoint(): string | undefined {
  if (process.env.CUSTOMER_UI_TELEMETRY_ENABLED !== "true") return;
  const url = new URL(process.env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT ?? "");
  if (
    !["http:", "https:"].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !url.pathname.endsWith("/v1/traces")
  )
    throw new Error("Invalid UI telemetry endpoint");
  return url.href;
}
export function traceHeader(): string | undefined {
  const current = context.getStore();
  return current ? `00-${current.traceId}-${current.spanId}-01` : undefined;
}
function route(path: string): string {
  if (path.startsWith("/admin")) return "/admin/*";
  if (path.startsWith("/identity-directories/")) return "/identity-directories/:directory/*";
  if (path.startsWith("/v1/identity-directories/"))
    return "/v1/identity-directories/:directory/auth/external/:provider/callback";
  if (["/", "/authorize", "/health/live", "/health/ready", "/theme"].includes(path)) return path;
  return "/other";
}
async function flush(url: string) {
  if (flushing || !queue.length) return;
  flushing = true;
  const spans = queue.splice(0, 128);
  try {
    await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        resourceSpans: [
          {
            resource: {
              attributes: [{ key: "service.name", value: { stringValue: "customer-identity-ui" } }],
            },
            scopeSpans: [{ scope: { name: "customer-identity-ui.http", version: "1" }, spans }],
          },
        ],
      }),
      signal: AbortSignal.timeout(2000),
      redirect: "error",
    });
  } catch {
    /* Telemetry is best effort; no raw exporter diagnostics. */
  } finally {
    flushing = false;
  }
}
export async function traced(request: Request, next: () => Promise<Response>): Promise<Response> {
  const url = endpoint();
  if (!url) return next();
  // Start a locally owned trace. Untrusted sampled flags and baggage are ignored.
  const traceId = randomBytes(16).toString("hex"),
    spanId = randomBytes(8).toString("hex"),
    start = BigInt(Date.now()) * 1000000n;
  return context.run({ traceId, spanId }, async () => {
    const response = await next();
    const method = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(
      request.method,
    )
      ? request.method
      : "OTHER";
    console.info(
      JSON.stringify({
        event: "http_request",
        trace_id: traceId,
        span_id: spanId,
        route: route(new URL(request.url).pathname),
        method,
        status: response.status,
      }),
    );
    if (queue.length < 512)
      queue.push({
        traceId,
        spanId,
        name: msg("adjacentTextParts", { v0: method, v1: route(new URL(request.url).pathname) }),
        kind: 2,
        startTimeUnixNano: start.toString(),
        endTimeUnixNano: (BigInt(Date.now()) * 1000000n).toString(),
        attributes: [
          { key: "http.request.method", value: { stringValue: method } },
          { key: "http.response.status_code", value: { intValue: String(response.status) } },
        ],
        status: { code: response.status >= 500 ? 2 : 1 },
      });
    void flush(url);
    return response;
  });
}
