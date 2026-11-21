import { createHash } from "node:crypto";
import { z } from "zod";
import { Field, FieldDescription, FieldLabel } from "../components/ui/field";
import { Input } from "../components/ui/input";
import { Button } from "../components/ui/button";
import { CopyValue, SecretInput } from "@auth360/identity-core-ui";
import { document, externalNavigation } from "../features/hosted/document";
import { formText, uuid } from "../lib/operations";
import { dispatch } from "./api/dispatch.generated";
import { ApiError, requireData } from "./api/client.server";
import type { Config } from "./config/config.server";
import { browser, redirect } from "./hosted.server";
import {
  assertSessionCapacity,
  cookie,
  nonce,
  sameSecret,
  seal,
  session,
  sessionName,
  setCookie,
  unseal,
} from "./security/cookies.server";
import { useId, type ReactNode } from "react";

type Flow = {
  browser: string;
  kind: "signup" | "recovery" | "enrollment" | "management" | "login";
  grant?: string;
  ceremony?: string;
  proof?: string;
  proofKind?: "signup" | "recovery" | "invitation";
  actorHash?: string;
};
type Grant = { enrollment_grant: string; expires_at_seconds: number };
type Options = { ceremony_id: string; public_options: Record<string, unknown> };
const fingerprint = (value: string) => createHash("sha256").update(value).digest("hex");

function TextField({
  name,
  label,
  description,
  secret = false,
  type = "text",
}: {
  name: string;
  label: string;
  description?: string;
  secret?: boolean;
  type?: string;
}) {
  const id = useId();
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {secret ? (
        <SecretInput
          id={id}
          label={label}
          name={name}
          autoComplete={name === "password" ? "current-password" : "off"}
          required
        />
      ) : (
        <Input
          id={id}
          name={name}
          type={type}
          autoComplete={type === "email" ? "email" : "off"}
          maxLength={name === "name" ? 80 : 1024}
          required
        />
      )}
      {description && <FieldDescription>{description}</FieldDescription>}
    </Field>
  );
}
function Form({
  action,
  csrf,
  children,
  submit = "Continue",
}: {
  action: string;
  csrf: string;
  children?: ReactNode;
  submit?: string;
}) {
  return (
    <form method="post" action={action} className="my-6 grid gap-5">
      <input type="hidden" name="_csrf" value={csrf} />
      {children}
      <Button type="submit">{submit}</Button>
    </form>
  );
}
function ceremonyPage(path: string, csrf: string, options: Options, registration: boolean) {
  return document(
    registration ? "Create your passkey" : "Verify your passkey",
    <>
      <p>
        Your device verifies you using its screen lock, PIN or biometrics. Auth360 receives a
        cryptographic proof. Your fingerprint, face and private key stay with your authenticator.
      </p>
      <form
        method="post"
        action={`${path}/finish`}
        data-passkey-kind={registration ? "registration" : "authentication"}
        data-passkey-options={JSON.stringify(options.public_options)}
        className="my-6 grid gap-5"
      >
        <input type="hidden" name="_csrf" value={csrf} />
        <input type="hidden" name="response" value="" />
        <Button type="button" data-passkey-start="">
          {registration ? "Create passkey" : "Use passkey"}
        </Button>
        <p data-passkey-status="" role="status" aria-live="polite" />
        <noscript>
          JavaScript is required only for the device passkey prompt. Enable it in a supported
          browser to continue, or use another permitted sign-in method.
        </noscript>
      </form>
      <a href={path.replace(/\/(register|login|action)$/, "/manage")}>Cancel and restart</a>
    </>,
    200,
    false,
    false,
    false,
    true,
  );
}
function kitPage(base: string, csrf: string, codes: string[], confirm: boolean) {
  return document(
    codes.length ? "Save your recovery codes" : "Activate your backup passkey",
    <>
      <p>
        {codes.length
          ? "Save these codes somewhere private and offline. Each works once, together with verification of your existing email. They will not be shown again. Losing every passkey and these codes means you cannot recover access through email alone."
          : "Your current recovery codes remain valid. Activate the new passkey, then sign in again to check it works."}
      </p>
      {codes.length > 0 && (
        <div className="my-6">
          <CopyValue native multiline label="One-time recovery codes" value={codes.join("\n")} />
        </div>
      )}
      {confirm ? (
        <Form
          action={`${base}/kit`}
          csrf={csrf}
          submit={codes.length ? "I saved my codes — activate passkey" : "Activate backup passkey"}
        >
          <input type="hidden" name="saved" value="true" />
        </Form>
      ) : (
        <a href={`${base}/login`}>I saved my codes — sign in again</a>
      )}
      <p>
        Keep a second passkey on a separate authenticator. A “backed up” status is a signed device
        report and does not prove that you can currently access another copy.
      </p>
    </>,
  );
}

/** Native non-hydrated product routes. Browser code receives only public options. */
async function nativePasskeyRoute(request: Request, config: Config): Promise<Response | undefined> {
  const url = new URL(request.url);
  const entry = url.pathname.match(
    /^\/identity-directories\/([0-9a-f-]{36})\/(?:passkeys\/(login|signup|recovery|verify|invitation|register|kit|manage|enroll|action|external)(?:\/(finish|[0-9a-f-]{36}))?|(passkey_signup|passkey_recovery))$/,
  );
  if (!entry) return;
  const directory = uuid.parse(entry[1]),
    base = `/identity-directories/${directory}/passkeys`,
    path = url.pathname;
  const kind = entry[2] ?? (entry[4] === "passkey_signup" ? "signup" : "recovery");
  const b = browser(request, config),
    name = `customer_passkey_${directory}`,
    purpose = `passkeys:${directory}`;
  let flow = unseal<Flow>(config, purpose, cookie(request, name));
  if (flow?.browser !== b.id) flow = undefined;
  const actor = session(request, config, directory);
  const save = (response: Response, next?: Flow) => {
    response.headers.append(
      "Set-Cookie",
      setCookie(config, name, next ? seal(config, purpose, next, 600) : "", next ? 600 : 0),
    );
    return response;
  };
  const invoke = async (
    operation: string,
    body?: unknown,
    token?: string,
    params: Record<string, string> = {},
  ) => {
    const result = await dispatch(
      config,
      token,
      `passkey_${operation}`,
      { identity_directory_id: directory, ...params },
      body,
      {},
      { "x-customer-browser": b.id, ...(flow?.grant ? { "x-passkey-grant": flow.grant } : {}) },
    );
    return { value: requireData(result), response: result.response };
  };
  if (request.method === "GET" && url.searchParams.has("token")) {
    if (!entry[4]) throw new ApiError(400);
    const tokens = url.searchParams.getAll("token");
    if (tokens.length !== 1 || !tokens[0] || tokens[0].length > 1024) throw new ApiError(400);
    return save(redirect(`${base}/verify`), {
      browser: b.id,
      kind: entry[4] === "passkey_signup" ? "signup" : "recovery",
      proof: tokens[0],
      proofKind: entry[4] === "passkey_signup" ? "signup" : "recovery",
    });
  }
  if (kind === "invitation" && request.method === "GET") {
    const proof = unseal<{ token: string; browser: string }>(
      config,
      `proof:/identity-directories/${directory}/invitation`,
      cookie(request, `customer_proof_${directory}_invitation`),
    );
    if (!proof || proof.browser !== b.id) throw new ApiError(401);
    return save(redirect(`${base}/verify`), {
      browser: b.id,
      kind: "signup",
      proof: proof.token,
      proofKind: "invitation",
    });
  }
  if (!["GET", "POST"].includes(request.method)) throw new ApiError(405);
  if (request.method === "POST") {
    const form = await request.formData();
    const fields: Record<string, string[]> = {
      signup: ["identifier", "display_name"],
      recovery: ["identifier", "recovery_code"],
      verify: [],
      enroll: ["password"],
      external: [],
      register: entry[3] === "finish" ? ["response"] : ["name"],
      login: entry[3] === "finish" ? ["response"] : ["identifier"],
      action: ["response"],
      kit: ["saved"],
      manage: ["action", "id", "revision", "name"],
    };
    const allowed = new Set(["_csrf", ...(fields[kind] ?? [])]);
    for (const [key, value] of form.entries())
      if (!allowed.has(key) || form.getAll(key).length !== 1 || typeof value !== "string")
        throw new ApiError(400);
    if (!sameSecret(formText(form, "_csrf"), b.id)) throw new ApiError(403);
    if (kind === "signup" || kind === "recovery") {
      const identifier = z.string().email().max(1024).parse(formText(form, "identifier"));
      await invoke(
        kind,
        kind === "signup"
          ? {
              identifier,
              display_name: z.string().trim().min(1).max(200).parse(formText(form, "display_name")),
            }
          : {
              identifier,
              recovery_code: z.string().min(1).max(1024).parse(formText(form, "recovery_code")),
            },
      );
      return save(
        document(
          "Check your email",
          <>
            <p>
              If the account and request are eligible, a confirmation link has been sent. Open it in
              this browser. This does not sign you in.
            </p>
            <a href={`${base}/login`}>Return to sign in</a>
            {config.localMailboxUrl && (
              <p>
                <a href={config.localMailboxUrl}>Open development inbox</a>
              </p>
            )}
          </>,
        ),
      );
    }
    if (kind === "verify") {
      if (!flow?.proof || !flow.proofKind) throw new ApiError(401);
      const { value } = await invoke(
        flow.proofKind === "recovery"
          ? "recovery_verify"
          : flow.proofKind === "invitation"
            ? "invitation_verify"
            : "signup_verify",
        { token: flow.proof },
      );
      const grant = value as Grant;
      return save(redirect(`${base}/register`), {
        browser: b.id,
        kind: flow.kind,
        grant: grant.enrollment_grant,
      });
    }
    if (kind === "enroll") {
      if (!actor) throw new ApiError(401);
      const { value } = await invoke(
        "password_enrollment",
        { password: z.string().min(1).max(1024).parse(formText(form, "password")) },
        actor.token,
      );
      return save(redirect(`${base}/register`), {
        browser: b.id,
        kind: "enrollment",
        grant: (value as Grant).enrollment_grant,
        actorHash: fingerprint(actor.token),
      });
    }
    if (kind === "external") {
      if (!actor || !entry[3]) throw new ApiError(401);
      const { value, response: upstreamResponse } = await invoke(
        "external_enrollment",
        undefined,
        actor.token,
        { provider_id: uuid.parse(entry[3]) },
      );
      const result = value as { grant: Grant; authorization_url: string };
      const upstream = new URL(result.authorization_url),
        selector = uuid.parse((upstream.searchParams.get("state") ?? "").split(".")[0]);
      const proofName = `customer_external_${selector}`,
        callback = `/v1/identity-directories/${directory}/auth/external/${entry[3]}/callback`;
      const cookies = upstreamResponse.headers.getSetCookie();
      if (cookies.length !== 1) throw new ApiError(503);
      const parts = cookies[0].split(";").map((v) => v.trim()),
        pair = parts.shift()!;
      if (
        !pair.startsWith(`${proofName}=`) ||
        !parts.includes(`Path=${callback}`) ||
        !parts.includes("HttpOnly") ||
        !parts.includes("SameSite=Lax") ||
        parts.some((v) => /^domain=/i.test(v))
      )
        throw new ApiError(503);
      const proof = pair.slice(proofName.length + 1);
      if (!/^[A-Za-z0-9_-]{1,256}$/.test(proof)) throw new ApiError(503);
      const response = save(externalNavigation(result.authorization_url), {
        browser: b.id,
        kind: "enrollment",
        grant: result.grant.enrollment_grant,
        actorHash: fingerprint(actor.token),
      });
      const flowName = `customer_flow_${selector}`;
      response.headers.append("Set-Cookie", setCookie(config, proofName, proof, 300, callback));
      response.headers.append(
        "Set-Cookie",
        setCookie(
          config,
          flowName,
          seal(
            config,
            flowName,
            {
              browser: b.id,
              directory,
              provider: entry[3],
              proof,
              sessionHash: fingerprint(actor.token),
              link: false,
              passkeyEnrollment: true,
            },
            300,
          ),
          300,
          callback,
        ),
      );
      return response;
    }
    if (["register", "action", "kit"].includes(kind)) {
      if (!flow?.grant) throw new ApiError(401);
      if (flow.actorHash && (!actor || fingerprint(actor.token) !== flow.actorHash))
        throw new ApiError(401);
    }
    if (kind === "login" || kind === "register" || kind === "action") {
      if (entry[3] === "finish") {
        if (
          !flow?.ceremony ||
          (kind === "login" && flow.kind !== "login") ||
          (kind === "action" && flow.kind !== "management")
        )
          throw new ApiError(401);
        const raw = formText(form, "response");
        if (raw.length > 65536) throw new ApiError(413);
        let authenticatorResponse: unknown;
        try {
          authenticatorResponse = JSON.parse(raw);
        } catch {
          throw new ApiError(400);
        }
        const { value } = await invoke(
          kind === "register"
            ? "registration_finish"
            : kind === "action"
              ? "management_finish"
              : "login_finish",
          { ceremony_id: flow.ceremony, response: authenticatorResponse },
          kind === "action" ? actor?.token : undefined,
        );
        if (kind === "login") {
          const result = value as { access_token: string; expires_at_seconds: number };
          assertSessionCapacity(request, directory);
          const seconds = Math.min(3600, result.expires_at_seconds - Math.floor(Date.now() / 1000));
          if (seconds <= 0 || typeof result.access_token !== "string") throw new ApiError(503);
          const pending = unseal<{ path: string; browser: string }>(
            config,
            `customer_return_${directory}`,
            cookie(request, `customer_return_${directory}`),
          );
          const allowedReturns = [
            `/identity-directories/${directory}/account/connections`,
            `/identity-directories/${directory}/organization_invitation`,
          ];
          const next =
            pending?.browser === b.id && allowedReturns.includes(pending.path)
              ? pending.path
              : `/identity-directories/${directory}/${cookie(request, `customer_interaction_${directory}`) ? "authorize" : "account"}`;
          const response = save(redirect(next));
          response.headers.append(
            "Set-Cookie",
            setCookie(
              config,
              sessionName(directory),
              seal(
                config,
                sessionName(directory),
                { token: result.access_token, csrf: nonce() },
                seconds,
              ),
              seconds,
            ),
          );
          if (pending?.browser === b.id && allowedReturns.includes(pending.path))
            response.headers.append(
              "Set-Cookie",
              setCookie(config, `customer_return_${directory}`, "", 0),
            );
          return response;
        }
        if (kind === "register") {
          const result = value as { grant: Grant; recovery_codes: string[] };
          return save(kitPage(base, b.id, result.recovery_codes, true), {
            ...flow,
            grant: result.grant.enrollment_grant,
            ceremony: undefined,
          });
        }
        const result = value as { outcome: string; grant?: Grant; recovery_codes?: string[] };
        if (result.outcome === "enrollment" && result.grant)
          return save(redirect(`${base}/register`), {
            browser: b.id,
            kind: "enrollment",
            grant: result.grant.enrollment_grant,
            actorHash: flow.actorHash,
          });
        const response = save(
          result.outcome === "recovery_codes"
            ? kitPage(base, b.id, result.recovery_codes ?? [], false)
            : document(
                "Passkey updated",
                <>
                  <p>Your change committed. Sign in again with a current permitted method.</p>
                  <a href={`${base}/login`}>Sign in with a passkey</a>
                </>,
              ),
        );
        response.headers.append("Set-Cookie", setCookie(config, sessionName(directory), "", 0));
        return response;
      }
      if (kind === "login") {
        const { value } = await invoke("login_begin", {
          identifier: z.string().email().max(1024).parse(formText(form, "identifier")),
        });
        const options = value as Options;
        return save(ceremonyPage(path, b.id, options, false), {
          browser: b.id,
          kind: "login",
          ceremony: options.ceremony_id,
        });
      }
      if (kind === "register") {
        const { value } = await invoke("registration_begin", {
          name: z.string().trim().min(1).max(80).parse(formText(form, "name")),
        });
        const options = value as Options;
        return save(ceremonyPage(path, b.id, options, true), {
          ...flow!,
          ceremony: options.ceremony_id,
        });
      }
      throw new ApiError(400);
    }
    if (kind === "manage") {
      if (!actor) throw new ApiError(401);
      const action = z
        .enum(["add_backup", "rename", "remove", "rotate_recovery_kit"])
        .parse(formText(form, "action"));
      const body =
        action === "rename" || action === "remove"
          ? {
              action,
              id: uuid.parse(formText(form, "id")),
              revision: z.coerce.number().int().positive().safe().parse(formText(form, "revision")),
              ...(action === "rename"
                ? { name: z.string().trim().min(1).max(80).parse(formText(form, "name")) }
                : {}),
            }
          : { action };
      const { value } = await invoke("management_begin", body, actor.token);
      const result = value as { grant: Grant; options: Options };
      return save(ceremonyPage(`${base}/action`, b.id, result.options, false), {
        browser: b.id,
        kind: "management",
        grant: result.grant.enrollment_grant,
        ceremony: result.options.ceremony_id,
        actorHash: fingerprint(actor.token),
      });
    }
    if (kind === "kit") {
      await invoke("registration_confirm", { saved: formText(form, "saved") === "true" });
      const response = save(
        document(
          "Passkey activated",
          <>
            <p>
              Sign in with your new passkey to finish. You have not been signed in automatically.
            </p>
            <a href={`${base}/login`}>Sign in with your passkey</a>
          </>,
        ),
      );
      response.headers.append("Set-Cookie", setCookie(config, sessionName(directory), "", 0));
      return response;
    }
    throw new ApiError(400);
  }
  if (kind === "login")
    return save(
      document(
        "Sign in with a passkey",
        <>
          <Form action={path} csrf={b.id}>
            <TextField name="identifier" label="Email address" type="email" />
          </Form>
          <p>Your account belongs to this identity directory.</p>
          <nav className="grid gap-3">
            <a href={`${base}/recovery`}>Lost all your passkeys?</a>
            <a href={`${base}/signup`}>Create an account with a passkey</a>
            <a href={`/identity-directories/${directory}/login`}>Other sign-in methods</a>
          </nav>
        </>,
      ),
    );
  if (kind === "signup" || kind === "recovery") {
    const options = requireData(
      await dispatch(config, undefined, "authentication_options", {
        identity_directory_id: directory,
      }),
    ) as { passkeys_allowed: boolean; signup_policy: string };
    if (!options.passkeys_allowed || (kind === "signup" && options.signup_policy !== "open"))
      throw new ApiError(403);
    return save(
      document(
        kind === "signup" ? "Create an account with a passkey" : "Recover access to your passkeys",
        <>
          <p>
            {kind === "signup"
              ? "No password is created. First verify your email, then create a passkey and save your offline recovery codes."
              : "You need one saved recovery code and access to your existing email. Email alone cannot replace your passkeys. Recovery creates a replacement passkey and retires previous keys, codes and sessions."}
          </p>
          <Form action={path} csrf={b.id}>
            <TextField name="identifier" label="Email address" type="email" />
            {kind === "signup" ? (
              <TextField name="display_name" label="Display name" />
            ) : (
              <TextField name="recovery_code" label="Saved recovery code" secret />
            )}
          </Form>
          <a href={`${base}/login`}>Return to sign in</a>
        </>,
      ),
    );
  }
  if (kind === "verify") {
    if (!flow?.proof) throw new ApiError(401);
    return document(
      "Confirm your email request",
      <>
        <p>
          Continue only if you started this {flow.kind} request. This step grants passkey enrollment
          only.
        </p>
        <Form action={path} csrf={b.id} submit="Confirm and continue" />
      </>,
    );
  }
  if (kind === "register") {
    if (!flow?.grant) throw new ApiError(401);
    return document(
      "Name your passkey",
      <>
        <Form action={path} csrf={b.id}>
          <TextField
            name="name"
            label="Passkey name"
            description="Use a name that helps you recognize this authenticator. Do not include secrets."
          />
        </Form>
        <a href={`${base}/manage`}>Cancel enrollment</a>
      </>,
    );
  }
  if (kind === "kit")
    return document(
      "Recovery codes are shown once",
      <>
        <p>
          The previous response contained your new codes. If you did not save them, restart
          enrollment or sign in with an existing passkey to rotate the kit. They cannot be
          retrieved.
        </p>
        <a href={`${base}/manage`}>Manage your passkeys</a>
      </>,
      409,
    );
  if (kind === "manage") {
    if (!actor) return redirect(`/identity-directories/${directory}/login`);
    const { value } = await invoke("inventory", undefined, actor.token);
    const items = (
      value as {
        items: {
          id: string;
          revision: number;
          name: string;
          backup_eligible: boolean;
          backed_up: boolean;
          last_used_at_seconds: number | null;
        }[];
      }
    ).items;
    return save(
      document(
        "Your passkeys",
        <>
          <p>
            Add a backup on a separate authenticator. Renaming, removing and rotating recovery codes
            require a fresh passkey prompt and sign you out after the change.
          </p>
          {items.length === 0 ? (
            <a href={`${base}/enroll`}>Set up your first passkey</a>
          ) : (
            <>
              <ul className="my-6 grid gap-6">
                {items.map((key) => (
                  <li className="rounded-lg border p-4" key={key.id}>
                    <h2 className="font-semibold">{key.name}</h2>
                    <p>
                      {key.backup_eligible
                        ? key.backed_up
                          ? "Authenticator reports this passkey is backed up."
                          : "This passkey supports backup; it is not currently reported as backed up."
                        : "This passkey is not reported as backup eligible."}
                    </p>
                    <p>
                      Last used:{" "}
                      {key.last_used_at_seconds
                        ? new Date(key.last_used_at_seconds * 1000).toISOString()
                        : "Not yet used"}
                    </p>
                    <Form action={path} csrf={b.id} submit="Verify and rename">
                      <input type="hidden" name="action" value="rename" />
                      <input type="hidden" name="id" value={key.id} />
                      <input type="hidden" name="revision" value={key.revision} />
                      <TextField name="name" label="New passkey name" />
                    </Form>
                    <Form action={path} csrf={b.id} submit="Verify and remove">
                      <input type="hidden" name="action" value="remove" />
                      <input type="hidden" name="id" value={key.id} />
                      <input type="hidden" name="revision" value={key.revision} />
                      <p>
                        Removing this passkey revokes existing access. You must keep another
                        permitted sign-in method.
                      </p>
                    </Form>
                  </li>
                ))}
              </ul>
              <Form action={path} csrf={b.id} submit="Verify and add a backup">
                <input type="hidden" name="action" value="add_backup" />
              </Form>
              <Form action={path} csrf={b.id} submit="Verify and replace recovery codes">
                <input type="hidden" name="action" value="rotate_recovery_kit" />
                <p>
                  This immediately invalidates all previous codes. Save the new kit when it appears.
                </p>
              </Form>
            </>
          )}
          <a href={`/identity-directories/${directory}/account`}>Return to your account</a>
        </>,
      ),
    );
  }
  if (kind === "enroll") {
    if (!actor) throw new ApiError(401);
    const security = requireData(
      await dispatch(config, actor.token, "customer_security", {
        identity_directory_id: directory,
      }),
    ) as { has_password: boolean };
    const links = requireData(
      await dispatch(config, actor.token, "external_links", { identity_directory_id: directory }),
    ) as { items: { provider_id: string; active: boolean; issuer: string }[] };
    return save(
      document(
        "Set up your first passkey",
        <>
          <p>
            Verify a current permitted sign-in method to authorize this enrollment. Your existing
            methods remain available if you cancel.
          </p>
          {security.has_password && (
            <Form action={path} csrf={b.id} submit="Verify password">
              <TextField name="password" label="Current password" secret />
            </Form>
          )}
          {links.items
            .filter((link) => link.active)
            .map((link) => (
              <Form
                key={link.provider_id}
                action={`${base}/external/${link.provider_id}`}
                csrf={b.id}
                submit="Verify with linked provider"
              >
                <p>{link.issuer}</p>
              </Form>
            ))}
          <a href={`${base}/manage`}>Cancel</a>
        </>,
      ),
    );
  }
  throw new ApiError(400);
}

/** Converts native input validation failures into safe client errors. */
export async function passkeyRoute(
  request: Request,
  config: Config,
): Promise<Response | undefined> {
  try {
    return await nativePasskeyRoute(request, config);
  } catch (error) {
    if (error instanceof z.ZodError) throw new ApiError(400, "invalid_request");
    throw error;
  }
}
