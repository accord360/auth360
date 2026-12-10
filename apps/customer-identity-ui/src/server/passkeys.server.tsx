import { msg } from "@auth360/ui-localization";
import { NativeInstant } from "@auth360/ui-localization/instant";
import { createHash } from "node:crypto";
import { z } from "zod";
import { Field, FieldDescription, FieldLabel } from "../components/ui/field";
import { Input } from "../components/ui/input";
import { Button } from "../components/ui/button";
import { CopyValue, SecretInput } from "@auth360/identity-core-ui";
import {
  document,
  documentFor,
  type HostedPresentation,
  externalNavigation,
} from "../features/hosted/document";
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
          autoComplete={name === "identifier" ? "username" : type === "email" ? "email" : "off"}
          maxLength={name === "name" ? 80 : 1024}
          required
          aria-describedby={description ? `${id}-help` : undefined}
          autoCapitalize={name === "identifier" ? "none" : undefined}
          spellCheck={name === "identifier" ? false : undefined}
        />
      )}
      {description && <FieldDescription id={`${id}-help`}>{description}</FieldDescription>}
    </Field>
  );
}
function Form({
  action,
  csrf,
  children,
  submit = msg("continue"),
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
function ceremonyPage(
  path: string,
  csrf: string,
  options: Options,
  registration: boolean,
  render = document,
) {
  return render(
    registration ? msg("createYourPasskey") : msg("verifyYourPasskey"),
    <>
      <p>{msg("yourDeviceVerifiesYouUsingItsScreenLock")}</p>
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
          {registration ? msg("createPasskey") : msg("usePasskey")}
        </Button>
        <p data-passkey-status="" role="status" aria-live="polite" />
        <noscript>{msg("javascriptIsRequiredOnlyForDevicePasskeyPrompt")}</noscript>
      </form>
      <a href={path.replace(/\/(register|login|action)$/, "/manage")}>{msg("cancelAndRestart")}</a>
    </>,
    200,
    false,
    false,
    false,
    true,
  );
}
function kitPage(base: string, csrf: string, codes: string[], confirm: boolean, render = document) {
  return render(
    codes.length ? msg("saveYourRecoveryCodes") : msg("activateYourBackupPasskey"),
    <>
      <p>
        {codes.length
          ? msg("saveTheseCodesSomewherePrivateAndOfflineEach")
          : msg("yourCurrentRecoveryCodesRemainValidActivateNew")}
      </p>
      {codes.length > 0 && (
        <div className="my-6">
          <CopyValue
            native
            multiline
            label={msg("oneTimeRecoveryCodes")}
            value={codes.join("\n")}
          />
        </div>
      )}
      {confirm ? (
        <Form
          action={`${base}/kit`}
          csrf={csrf}
          submit={codes.length ? msg("iSavedMyCodesActivatePasskey") : msg("activateBackupPasskey")}
        >
          <input type="hidden" name="saved" value="true" />
        </Form>
      ) : (
        <a href={`${base}/login`}>{msg("iSavedMyCodesSignInAgain")}</a>
      )}
      <p>{msg("keepSecondPasskeyOnSeparateAuthenticatorBackedUp")}</p>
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
  const presentation: HostedPresentation = { audience: "customer" };
  const document = documentFor(presentation);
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
          msg("checkYourEmail"),
          <>
            <p>{msg("ifAccountAndRequestAreEligibleConfirmationLink")}</p>
            <a href={`${base}/login`}>{msg("returnToSignIn")}</a>
            {config.localMailboxUrl && (
              <p>
                <a href={config.localMailboxUrl}>{msg("openTestInbox")}</a>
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
          return save(kitPage(base, b.id, result.recovery_codes, true, document), {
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
            ? kitPage(base, b.id, result.recovery_codes ?? [], false, document)
            : document(
                msg("passkeyUpdated"),
                <>
                  <p>{msg("yourChangeCommittedSignInAgainWithCurrent")}</p>
                  <a href={`${base}/login`}>{msg("signInWithPasskey")}</a>
                </>,
              ),
        );
        response.headers.append("Set-Cookie", setCookie(config, sessionName(directory), "", 0));
        return response;
      }
      if (kind === "login") {
        const { value } = await invoke("login_begin", {
          identifier: z.string().min(1).max(1024).parse(formText(form, "identifier")),
        });
        const options = value as Options;
        return save(ceremonyPage(path, b.id, options, false, document), {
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
        return save(ceremonyPage(path, b.id, options, true, document), {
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
      return save(ceremonyPage(`${base}/action`, b.id, result.options, false, document), {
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
          msg("passkeyActivated"),
          <>
            <p>{msg("signInWithYourNewPasskeyToFinish")}</p>
            <a href={`${base}/login`}>{msg("signInWithYourPasskey")}</a>
          </>,
        ),
      );
      response.headers.append("Set-Cookie", setCookie(config, sessionName(directory), "", 0));
      return response;
    }
    throw new ApiError(400);
  }
  if (["login", "signup", "recovery"].includes(kind)) {
    const options = requireData(
      await dispatch(config, undefined, "authentication_options", {
        identity_directory_id: directory,
      }),
    ) as { name?: string; passkeys_allowed: boolean; signup_policy: string };
    presentation.productName = options.name?.trim() || undefined;
    if (!options.passkeys_allowed || (kind === "signup" && options.signup_policy !== "open"))
      throw new ApiError(403);
    if (kind === "login")
      return save(
        document(
          presentation.productName
            ? msg("passkeySignInToProduct", { v0: presentation.productName })
            : msg("signInWithPasskey"),
          <>
            <Form action={path} csrf={b.id}>
              <TextField
                name="identifier"
                label={msg("emailAddressOrUsername")}
                description={msg("useEmailAddressOrUsernameForYourAccount")}
              />
            </Form>
            <nav className="grid gap-3">
              <a href={`${base}/recovery`}>{msg("lostAllYourPasskeys")}</a>
              {options.signup_policy === "open" && (
                <a href={`${base}/signup`}>{msg("createAnAccountWithPasskey")}</a>
              )}
              <a href={`/identity-directories/${directory}/login`}>{msg("otherSignInMethods")}</a>
            </nav>
          </>,
        ),
      );
    if (kind === "signup" || kind === "recovery") {
      return save(
        document(
          kind === "signup"
            ? msg("createAnAccountWithPasskey")
            : msg("recoverAccessToYourPasskeys"),
          <>
            <p>
              {kind === "signup"
                ? msg("noPasswordIsCreatedFirstVerifyYourEmail")
                : msg("youNeedOneSavedRecoveryCodeAndAccess")}
            </p>
            <Form action={path} csrf={b.id}>
              <TextField name="identifier" label={msg("emailAddress")} type="email" />
              {kind === "signup" ? (
                <TextField name="display_name" label={msg("displayName")} />
              ) : (
                <TextField name="recovery_code" label={msg("savedRecoveryCode")} secret />
              )}
            </Form>
            <a href={`${base}/login`}>{msg("returnToSignIn")}</a>
          </>,
        ),
      );
    }
  }
  if (kind === "verify") {
    if (!flow?.proof) throw new ApiError(401);
    return document(
      msg("confirmYourEmailRequest"),
      <>
        <p>
          {msg("continueOnlyIfYouStarted")}
          {flow.kind}
          {msg("requestStepGrantsPasskeyEnrollmentOnly")}
        </p>
        <Form action={path} csrf={b.id} submit={msg("confirmAndContinue")} />
      </>,
    );
  }
  if (kind === "register") {
    if (!flow?.grant) throw new ApiError(401);
    return document(
      msg("nameYourPasskey"),
      <>
        <Form action={path} csrf={b.id}>
          <TextField
            name="name"
            label={msg("passkeyName")}
            description={msg("useNameHelpsYouRecognizeAuthenticatorDoNot")}
          />
        </Form>
        <a href={`${base}/manage`}>{msg("cancelEnrollment")}</a>
      </>,
    );
  }
  if (kind === "kit")
    return document(
      msg("recoveryCodesAreShownOnce"),
      <>
        <p>{msg("previousResponseContainedYourNewCodesIfYou")}</p>
        <a href={`${base}/manage`}>{msg("manageYourPasskeys")}</a>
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
        msg("yourPasskeys"),
        <>
          <p>{msg("addBackupOnSeparateAuthenticatorRenamingRemovingAnd")}</p>
          {items.length === 0 ? (
            <a href={`${base}/enroll`}>{msg("setUpYourFirstPasskey")}</a>
          ) : (
            <>
              <ul className="my-6 grid gap-6">
                {items.map((key) => (
                  <li className="rounded-lg border p-4" key={key.id}>
                    <h2 className="font-semibold">{key.name}</h2>
                    <p>
                      {key.backup_eligible
                        ? key.backed_up
                          ? msg("authenticatorReportsPasskeyIsBackedUp")
                          : msg("passkeySupportsBackupItIsNotCurrentlyReported")
                        : msg("passkeyIsNotReportedAsBackupEligible")}
                    </p>
                    <p>
                      {msg("lastUsed")}{" "}
                      {key.last_used_at_seconds ? (
                        <NativeInstant value={key.last_used_at_seconds} />
                      ) : (
                        msg("notYetUsed")
                      )}
                    </p>
                    <Form action={path} csrf={b.id} submit={msg("verifyAndRename")}>
                      <input type="hidden" name="action" value="rename" />
                      <input type="hidden" name="id" value={key.id} />
                      <input type="hidden" name="revision" value={key.revision} />
                      <TextField name="name" label={msg("newPasskeyName")} />
                    </Form>
                    <Form action={path} csrf={b.id} submit={msg("verifyAndRemove")}>
                      <input type="hidden" name="action" value="remove" />
                      <input type="hidden" name="id" value={key.id} />
                      <input type="hidden" name="revision" value={key.revision} />
                      <p>{msg("removingPasskeyRevokesExistingAccessYouMustKeep")}</p>
                    </Form>
                  </li>
                ))}
              </ul>
              <Form action={path} csrf={b.id} submit={msg("verifyAndAddBackup")}>
                <input type="hidden" name="action" value="add_backup" />
              </Form>
              <Form action={path} csrf={b.id} submit={msg("verifyAndReplaceRecoveryCodes")}>
                <input type="hidden" name="action" value="rotate_recovery_kit" />
                <p>{msg("immediatelyInvalidatesAllPreviousCodesSaveNewKit")}</p>
              </Form>
            </>
          )}
          <a href={`/identity-directories/${directory}/account`}>{msg("returnToYourAccount")}</a>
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
        msg("setUpYourFirstPasskey"),
        <>
          <p>{msg("verifyCurrentPermittedSignInMethodToAuthorize")}</p>
          {security.has_password && (
            <Form action={path} csrf={b.id} submit={msg("verifyPassword")}>
              <TextField name="password" label={msg("currentPassword")} secret />
            </Form>
          )}
          {links.items
            .filter((link) => link.active)
            .map((link) => (
              <Form
                key={link.provider_id}
                action={`${base}/external/${link.provider_id}`}
                csrf={b.id}
                submit={msg("verifyWithLinkedProvider")}
              >
                <p>{link.issuer}</p>
              </Form>
            ))}
          <a href={`${base}/manage`}>{msg("cancel")}</a>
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
