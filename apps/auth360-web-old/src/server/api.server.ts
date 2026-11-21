import createClient from "openapi-fetch";
import { getRequest } from "@tanstack/react-start/server";
import type { paths } from "@auth360/api-client/managed";
import type { paths as StandalonePaths } from "@auth360/api-client/standalone";
import type { WebConfig } from "./config.server";
import { ApiFailure } from "./http.server";

function correlationHeaders(config: WebConfig) {
  let requestId = config.requestId;
  try {
    requestId ??= getRequest().headers.get("X-Request-ID") ?? undefined;
  } catch {
    /* Native auth routes provide metadata explicitly. */
  }
  return requestId ? { "X-Request-ID": requestId } : {};
}

export function managementApi(config: WebConfig, session?: string) {
  return createClient<paths>({
    baseUrl: config.apiUrl,
    headers: {
      ...correlationHeaders(config),
      ...(session ? { Cookie: `auth360_management_session=${session}` } : {}),
    },
    fetch: (request) =>
      fetch(request, {
        redirect: "manual",
        signal: AbortSignal.any([request.signal, AbortSignal.timeout(10_000)]),
      }).catch(() => {
        throw new ApiFailure(
          502,
          "API_UNAVAILABLE",
          "Auth360 is temporarily unavailable. Try again.",
        );
      }),
  });
}

export function standaloneApi(config: WebConfig, session: string) {
  return createClient<StandalonePaths>({
    baseUrl: config.apiUrl,
    headers: { ...correlationHeaders(config), Cookie: `auth360_management_session=${session}` },
    fetch: (request) =>
      fetch(request, {
        redirect: "manual",
        signal: AbortSignal.any([request.signal, AbortSignal.timeout(10_000)]),
      }).catch(() => {
        throw new ApiFailure(
          502,
          "API_UNAVAILABLE",
          "Auth360 is temporarily unavailable. Try again.",
        );
      }),
  });
}

export function unwrap<T>(result: { data?: T; error?: unknown; response: Response }): T {
  if (!result.response.ok) {
    const error = result.error as { error?: { code?: string; message?: string } } | undefined;
    throw new ApiFailure(
      result.response.status,
      error?.error?.code ?? "API_ERROR",
      result.response.status < 500
        ? (error?.error?.message ?? "This operation is unavailable.")
        : "Auth360 is temporarily unavailable. Try again.",
    );
  }
  return result.data as T;
}
