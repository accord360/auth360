import { msg } from "@auth360/ui-localization";
import { createHash } from "node:crypto";
import { formText, uuid } from "../lib/operations";
import { externalNavigation } from "../features/hosted/document";
import type { Config } from "./config/config.server";
import { ApiError } from "./api/client.server";
import { browser, redirect } from "./hosted.server";
import { cookie, seal, unseal, setCookie, sameSecret, session } from "./security/cookies.server";
import { traceHeader } from "./telemetry.server";
interface ConnectionFlow {
  browser: string;
  directory: string;
  connector: string;
  proof: string;
  sessionHash: string;
  interactionHash?: string;
  accountReconnect?: boolean;
}
const fingerprint = (value: string) => createHash("sha256").update(value).digest("hex");
/** Native connection consent never creates or replaces a customer login session. */
export async function connectionRoute(
  request: Request,
  config: Config,
): Promise<Response | undefined> {
  const url = new URL(request.url);
  const start = url.pathname.match(
    /^\/identity-directories\/([0-9a-f-]{36})\/connections\/([0-9a-f-]{36})\/start$/,
  );
  const callback = url.pathname.match(
    /^\/v1\/identity-directories\/([0-9a-f-]{36})\/connections\/([0-9a-f-]{36})\/callback$/,
  );
  if (!start && !callback) return;
  const match = start ?? callback!;
  const directory = uuid.parse(match[1]),
    connector = uuid.parse(match[2]);
  const current = session(request, config, directory),
    b = browser(request, config);
  const home = `/identity-directories/${directory}/account/connections`;
  const callbackPath = `/v1/identity-directories/${directory}/connections/${connector}/callback`;
  const send = async (path: string, init: RequestInit) => {
    const headers = new Headers(init.headers);
    headers.set("Origin", config.origin);
    headers.set("Authorization", `Bearer ${current!.token}`);
    const trace = traceHeader();
    if (trace) headers.set("traceparent", trace);
    const response = await fetch(`${config.apiUrl}${path}`, {
      ...init,
      headers,
      signal: AbortSignal.timeout(15000),
      redirect: "manual",
      cache: "no-store",
    });
    if (!response.ok) throw new ApiError(response.status);
    return response;
  };
  if (start) {
    if (request.method !== "POST") throw new ApiError(405);
    if (!current) throw new ApiError(401);
    const form = await request.formData();
    if (!sameSecret(formText(form, "_csrf"), current.csrf)) throw new ApiError(403);
    let reconnect = formText(form, "reconnect_id");
    const account = formText(form, "reconnect_account_id");
    const accountReconnect = !!account;
    // Retired sealed queues must not start further per-permission consent prompts.
    if (formText(form, "reconnect_continue")) throw new ApiError(400);
    if (account && (reconnect || formText(form, "return_to_consent") === "true"))
      throw new ApiError(400);
    if (account) reconnect = uuid.parse(account);
    const interactionCookie = cookie(request, `customer_interaction_${directory}`);
    const interaction =
      formText(form, "return_to_consent") === "true"
        ? unseal<{ handle: string; browser: string }>(
            config,
            `customer_interaction_${directory}`,
            interactionCookie,
          )
        : undefined;
    if (
      formText(form, "return_to_consent") === "true" &&
      (!interaction || interaction.browser !== b.id)
    )
      throw new ApiError(400);
    let scopes: string[] | undefined;
    if (interaction) {
      const interactionId = uuid.parse(interaction.handle.split(".")[0]);
      const details = await send(
        `/v1/identity-directories/${directory}/interactions/${interactionId}`,
        {
          headers: { "X-Interaction-Proof": interaction.handle },
        },
      );
      const view = (await details.json()) as {
        delegation?: { connector_id: string; provider_scopes: string[] } | null;
      };
      if (
        !view.delegation ||
        view.delegation.connector_id !== connector ||
        !Array.isArray(view.delegation.provider_scopes)
      )
        throw new ApiError(400);
      scopes = view.delegation.provider_scopes;
      const eligibilityResponse = await send(
        `/v1/identity-directories/${directory}/interactions/${interactionId}/authentication`,
        { method: "POST", headers: { "X-Interaction-Proof": interaction.handle } },
      );
      const eligibility = (await eligibilityResponse.json()) as {
        status: string;
        redirect_uri?: string;
      };
      if (["reauthentication_required", "duration_unavailable"].includes(eligibility.status))
        return redirect(`/identity-directories/${directory}/authorize`);
      if (eligibility.status === "restart_required" && eligibility.redirect_uri) {
        const next = externalNavigation(eligibility.redirect_uri);
        next.headers.append(
          "Set-Cookie",
          setCookie(config, `customer_interaction_${directory}`, "", 0),
        );
        return next;
      }
      if (eligibility.status !== "ready") throw new ApiError(400);
    }
    let response: Response;
    try {
      response = await send(
        `/v1/identity-directories/${directory}/connections/${connector}/start`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            reconnect_id: reconnect ? uuid.parse(reconnect) : null,
            scopes,
            ...(accountReconnect ? { reconnect_account: true } : {}),
          }),
        },
      );
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 401) throw error;
      if (interaction) return redirect(`/identity-directories/${directory}/authorize`);
      // Account-origin Connect needs fresh customer authentication. Return only to
      // this directory's connection list; never replay a POST or replace the
      // identity/session bound to an application consent interaction.
      const next = redirect(`/identity-directories/${directory}/login`);
      next.headers.append("Set-Cookie", b.header);
      next.headers.append(
        "Set-Cookie",
        setCookie(
          config,
          `customer_return_${directory}`,
          seal(config, `customer_return_${directory}`, { path: home, browser: b.id }, 300),
          300,
        ),
      );
      return next;
    }
    const value = (await response.json()) as { authorization_url: string };
    const upstream = new URL(value.authorization_url);
    if (upstream.protocol !== "https:" || upstream.username || upstream.password || upstream.hash)
      throw new ApiError(503);
    const selector = uuid.parse((upstream.searchParams.get("state") ?? "").split(".")[0]);
    const proofName = `customer_connection_${selector}`,
      flowName = `customer_connection_flow_${selector}`;
    const cookies = response.headers.getSetCookie();
    if (cookies.length !== 1) throw new ApiError(503);
    const parts = cookies[0].split(";").map((s) => s.trim()),
      pair = parts.shift()!;
    if (
      !pair.startsWith(`${proofName}=`) ||
      !parts.includes(`Path=${callbackPath}`) ||
      !parts.includes("HttpOnly") ||
      !parts.includes("SameSite=Lax") ||
      parts.some((p) => /^domain=/i.test(p))
    )
      throw new ApiError(503);
    const proof = pair.slice(proofName.length + 1);
    if (!/^[A-Za-z0-9_-]{1,256}$/.test(proof)) throw new ApiError(503);
    const flow: ConnectionFlow = {
      browser: b.id,
      directory,
      connector,
      proof,
      accountReconnect,
      sessionHash: fingerprint(current.token),
      interactionHash:
        interaction && interactionCookie ? fingerprint(interactionCookie) : undefined,
    };
    const next = externalNavigation(upstream.href);
    next.headers.append("Set-Cookie", setCookie(config, proofName, proof, 300, callbackPath));
    next.headers.append(
      "Set-Cookie",
      setCookie(config, flowName, seal(config, flowName, flow, 300), 300, callbackPath),
    );
    return next;
  }
  if (request.method !== "GET") throw new ApiError(405);
  const parsed = uuid.safeParse((url.searchParams.get("state") ?? "").split(".")[0]);
  if (!parsed.success) return redirect(`${home}?connection_error=invalid`);
  const proofName = `customer_connection_${parsed.data}`,
    flowName = `customer_connection_flow_${parsed.data}`;
  const clear = (response: Response) => {
    for (const name of [proofName, flowName])
      response.headers.append("Set-Cookie", setCookie(config, name, "", 0, callbackPath));
    return response;
  };
  let returnPath = home;
  try {
    const flow = unseal<ConnectionFlow>(config, flowName, cookie(request, flowName));
    if (
      !current ||
      !flow ||
      flow.browser !== b.id ||
      flow.directory !== directory ||
      flow.connector !== connector ||
      flow.sessionHash !== fingerprint(current.token) ||
      !sameSecret(flow.proof, cookie(request, proofName) ?? "")
    )
      throw new ApiError(401);
    if (flow.interactionHash) {
      const original = cookie(request, `customer_interaction_${directory}`);
      if (!original || fingerprint(original) !== flow.interactionHash) throw new ApiError(400);
      returnPath = `/identity-directories/${directory}/authorize`;
    }
    const query = new URLSearchParams();
    for (const key of ["state", "code", "error", "error_description", "session_state"]) {
      const values = url.searchParams.getAll(key);
      if (values.length > 1 || values.some((v) => v.length > 4096)) throw new ApiError(400);
      if (values.length) query.set(key, values[0]);
    }
    const response = await send(`${callbackPath}?${query}`, {
      headers: { Cookie: `${proofName}=${flow.proof}` },
    });
    const result = (await response.json()) as { connection_id: string | null };
    if (result.connection_id === null)
      return clear(redirect(`${returnPath}?connection_error=cancelled`));
    uuid.parse(result.connection_id);
    if (flow.accountReconnect) return clear(redirect(home));
    if (flow.interactionHash) return clear(redirect(returnPath));
    return clear(redirect(`${home}/${uuid.parse(result.connection_id)}`));
  } catch (error) {
    const status = error instanceof ApiError ? error.status : 503;
    const reason = status >= 500 ? "unavailable" : status === 409 ? "changed" : "invalid";
    return clear(redirect(`${returnPath}?connection_error=${reason}`));
  }
}
