import { traceHeader } from "../telemetry.server";
import createClient from "openapi-fetch";
import type { paths } from "@auth360/customer-identity-api-client";
import type { Config } from "../config/config.server";
export class ApiError extends Error {
  constructor(
    public status: number,
    public code = "unavailable",
  ) {
    super(code);
  }
}
export function api(config: Config, token?: string, headers: Record<string, string> = {}) {
  return createClient<paths>({
    baseUrl: config.apiUrl,
    headers: {
      ...headers,
      Origin: config.origin,
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    fetch: async (request: Request) => {
      const trace = traceHeader();
      if (trace) request.headers.set("traceparent", trace);
      try {
        return await fetch(
          new Request(request, {
            signal: AbortSignal.timeout(8000),
            redirect: "manual",
            cache: "no-store",
          }),
        );
      } catch {
        throw new ApiError(503);
      }
    },
  });
}
export function requireData<T>(result: { data?: T; error?: unknown; response: Response }): T {
  if (!result.response.ok || result.data === undefined) {
    const body = result.error as { error?: string } | undefined;
    throw new ApiError(
      result.response.status,
      typeof body?.error === "string" ? body.error : "request_failed",
    );
  }
  return result.data;
}
export function errorMessage(status: number, code?: string): string {
  if (code === "authorization_duration_unavailable")
    return "This application requests more time than your sign-in session permits. Ask the application developer to configure a shorter approval period. No access was granted.";
  if (status === 503 && code === "vault_unavailable")
    return "Connected apps require independent vault encryption. Ask the deployment operator to configure CUSTOMER_VAULT_BACKEND and its encryption key or KMS key, then restart the API. Enter Google client credentials here only after vault custody is available.";
  if (status === 503 && code === "delivery_unavailable")
    return "Email delivery is not configured for this deployment. Ask the operator to configure SMTP and the delivery encryption key before sending invitations or recovery emails.";
  return (
    (
      {
        400: "Check the supplied values and try again.",
        401: "Please sign in again.",
        403: "You do not have permission for this action, or recent sign-in is required.",
        404: "This item is unavailable.",
        409: "This item changed or has an active dependency. Reload before trying again.",
        429: "Too many attempts. Please wait before trying again.",
      } as Record<number, string>
    )[status] ??
    "The service is temporarily unavailable. If you submitted a change, reload to check its status before retrying."
  );
}
