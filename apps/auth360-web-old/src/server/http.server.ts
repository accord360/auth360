import type { WebConfig } from "./config.server";

export class ApiFailure extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

// All callers provide literal/validated operation paths. Never proxy arbitrary URLs.
export async function apiRequest<T>(
  config: WebConfig,
  path: string,
  options: { method?: string; body?: unknown; session?: string } = {},
): Promise<T> {
  if (!path.startsWith("/") || path.startsWith("//") || path.includes("\\"))
    throw new ApiFailure(400, "INVALID_PATH", "Invalid operation.");
  let response: Response;
  try {
    response = await fetch(`${config.apiUrl}${path}`, {
      method: options.method ?? "GET",
      headers: {
        Accept: "application/json",
        ...(options.body === undefined ? {} : { "Content-Type": "application/json" }),
        ...(options.session ? { Cookie: `auth360_management_session=${options.session}` } : {}),
      },
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: AbortSignal.timeout(10_000),
      redirect: "manual",
    });
  } catch {
    throw new ApiFailure(502, "API_UNAVAILABLE", "Auth360 is temporarily unavailable. Try again.");
  }
  if (!response.ok) {
    const error = (await response.json().catch(() => null)) as {
      error?: { code?: string; message?: string };
    } | null;
    throw new ApiFailure(
      response.status,
      error?.error?.code ?? "API_ERROR",
      response.status < 500
        ? (error?.error?.message ?? "This operation is unavailable.")
        : "Auth360 is temporarily unavailable. Try again.",
    );
  }
  const body = await response.text();
  if (!body) return undefined as T;
  try {
    return JSON.parse(body) as T;
  } catch {
    throw new ApiFailure(502, "INVALID_RESPONSE", "Auth360 returned an invalid response.");
  }
}
