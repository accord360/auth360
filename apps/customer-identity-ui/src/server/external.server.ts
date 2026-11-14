import { formText } from "../lib/operations";
import { traceHeader } from "./telemetry.server";
import { externalNavigation } from "../features/hosted/document";
import { createHash } from "node:crypto";
import type { Config } from "./config/config.server";
import { ApiError, requireData } from "./api/client.server";
import { dispatch } from "./api/dispatch.generated";
import { browser, redirect } from "./hosted.server";
import {
  assertSessionCapacity,
  cookie,
  seal,
  unseal,
  setCookie,
  sameSecret,
  session,
  sessionName,
  nonce,
} from "./security/cookies.server";
import { uuid } from "../lib/operations";
interface Flow {
  browser: string;
  directory: string;
  provider: string;
  proof: string;
  sessionHash?: string;
  link: boolean;
  passkeyEnrollment?: boolean;
}
const fingerprint = (value: string) => createHash("sha256").update(value).digest("hex");
export async function externalRoute(
  request: Request,
  config: Config,
): Promise<Response | undefined> {
  const url = new URL(request.url),
    start = url.pathname.match(
      /^\/identity-directories\/([0-9a-f-]{36})\/external\/([0-9a-f-]{36})\/(start|link)$/,
    );
  if (start) {
    if (request.method !== "POST") throw new ApiError(405);
    const directory = uuid.parse(start[1]),
      provider = uuid.parse(start[2]),
      link = start[3] === "link",
      b = browser(request, config);
    const form = await request.formData();
    if (!sameSecret(formText(form, "_csrf"), b.id)) throw new ApiError(403);
    const current = session(request, config, directory);
    if (link && !current) throw new ApiError(401);
    const result = await dispatch(
      config,
      link ? current?.token : undefined,
      link ? "external_link_start" : "external_start",
      { identity_directory_id: directory, provider_id: provider },
      { callback_mode: "hosted_ui" },
    );
    const value = requireData(result) as { authorization_url: string };
    const upstream = new URL(value.authorization_url),
      state = upstream.searchParams.get("state") ?? "",
      selector = uuid.parse(state.split(".")[0]);
    const expected = `customer_external_${selector}`,
      path = `/v1/identity-directories/${directory}/auth/external/${provider}/callback`;
    const cookies = result.response.headers.getSetCookie();
    if (cookies.length !== 1) throw new ApiError(503);
    const parts = cookies[0].split(";").map((s) => s.trim()),
      pair = parts.shift()!;
    if (
      !pair.startsWith(`${expected}=`) ||
      !parts.includes(`Path=${path}`) ||
      !parts.includes("HttpOnly") ||
      !parts.includes("SameSite=Lax") ||
      parts.some((p) => /^domain=/i.test(p))
    )
      throw new ApiError(503);
    const proof = pair.slice(expected.length + 1);
    if (!/^[A-Za-z0-9_-]+$/.test(proof) || proof.length > 256) throw new ApiError(503);
    const name = `customer_flow_${selector}`,
      flow: Flow = {
        browser: b.id,
        directory,
        provider,
        proof,
        link,
        sessionHash: current ? fingerprint(current.token) : undefined,
      };
    const response = externalNavigation(upstream.href);
    response.headers.append("Set-Cookie", setCookie(config, expected, proof, 300, path));
    response.headers.append(
      "Set-Cookie",
      setCookie(config, name, seal(config, name, flow, 300), 300, path),
    );
    response.headers.append("Set-Cookie", b.header);
    return response;
  }
  const callback = url.pathname.match(
    /^\/v1\/identity-directories\/([0-9a-f-]{36})\/auth\/external\/([0-9a-f-]{36})\/callback$/,
  );
  if (!callback) return;
  if (request.method !== "GET") throw new ApiError(405);
  const directory = uuid.parse(callback[1]),
    provider = uuid.parse(callback[2]),
    state = url.searchParams.get("state") ?? "";
  const parsedSelector = uuid.safeParse(state.split(".")[0]);
  if (!parsedSelector.success)
    return redirect(`/identity-directories/${directory}/login?external_error=invalid`);
  const selector = parsedSelector.data,
    name = `customer_flow_${selector}`,
    proofName = `customer_external_${selector}`;
  const flow = unseal<Flow>(config, name, cookie(request, name)),
    b = browser(request, config),
    current = session(request, config, directory);
  const clear = (response: Response) => {
    for (const n of [name, proofName])
      response.headers.append("Set-Cookie", setCookie(config, n, "", 0, url.pathname));
    return response;
  };
  try {
    if (
      !flow ||
      flow.browser !== b.id ||
      flow.directory !== directory ||
      flow.provider !== provider ||
      !sameSecret(flow.proof, cookie(request, proofName) ?? "") ||
      (flow.sessionHash ?? "") !== (current ? fingerprint(current.token) : "")
    )
      throw new ApiError(403);
    const query = new URLSearchParams();
    for (const key of ["state", "code", "error", "error_description", "session_state"]) {
      const values = url.searchParams.getAll(key);
      if (values.length > 1 || values.some((v) => v.length > 4096)) throw new ApiError(400);
      if (values.length) query.set(key, values[0]);
    }
    const response = await fetch(`${config.apiUrl}${url.pathname}?${query}`, {
      headers: {
        Cookie: `${proofName}=${flow.proof}`,
        Origin: config.origin,
        ...(traceHeader() ? { traceparent: traceHeader()! } : {}),
      },
      signal: AbortSignal.timeout(8000),
      redirect: "manual",
      cache: "no-store",
    });
    if (!response.ok) throw new ApiError(response.status);
    const value = (await response.json()) as { access_token?: string; expires_in_seconds?: number };
    if (query.has("error"))
      return clear(redirect(`/identity-directories/${directory}/login?external_error=cancelled`));
    if (flow.passkeyEnrollment) {
      if (value.access_token != null) throw new ApiError(503);
      return clear(redirect(`/identity-directories/${directory}/passkeys/register`));
    }
    const next = redirect(
      `/identity-directories/${directory}/${cookie(request, `customer_interaction_${directory}`) ? "authorize" : "account"}`,
    );
    if (!flow.link) {
      assertSessionCapacity(request, directory);
      if (
        typeof value.access_token !== "string" ||
        !Number.isInteger(value.expires_in_seconds) ||
        value.expires_in_seconds! <= 0
      )
        throw new ApiError(503);
      const seconds = Math.min(value.expires_in_seconds!, 3600);
      next.headers.append(
        "Set-Cookie",
        setCookie(
          config,
          sessionName(directory),
          seal(
            config,
            sessionName(directory),
            { token: value.access_token, csrf: nonce() },
            seconds,
          ),
          seconds,
        ),
      );
    }
    return clear(next);
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "external_callback_failed",
        status: error instanceof ApiError ? error.status : 503,
      }),
    );
    const status = error instanceof ApiError ? error.status : 503;
    const reason = status >= 500 ? "unavailable" : status === 401 ? "rejected" : "invalid";
    return clear(redirect(`/identity-directories/${directory}/login?external_error=${reason}`));
  }
}
