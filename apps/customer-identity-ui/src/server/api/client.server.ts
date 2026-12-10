import { msg } from "@auth360/ui-localization";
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
    return msg("approvalDurationExceedsSessionDeveloper");
  if (status === 503 && code === "vault_unavailable")
    return msg("connectedAppsRequireIndependentVaultEncryptionAskDeployment");
  if (status === 503 && code === "delivery_unavailable")
    return msg("emailDeliveryIsNotConfiguredForDeploymentAsk");
  return (
    (
      {
        400: msg("checkSuppliedValuesAndTryAgain"),
        401: msg("pleaseSignInAgain"),
        403: msg("youDoNotHavePermissionForActionOr"),
        404: msg("itemIsUnavailable"),
        409: msg("itemChangedOrHasActiveDependencyReloadBefore"),
        429: msg("tooManyAttemptsPleaseWaitBeforeTryingAgain"),
      } as Record<number, string>
    )[status] ??
    "The service is temporarily unavailable. If you submitted a change, reload to check its status before retrying."
  );
}
