import { msg, translateKnown, currentLocale, currentPath } from "@auth360/ui-localization";
import { UIStrings } from "@auth360/identity-core-ui";
import { LocaleControls, nativeLocaleScript } from "@auth360/ui-localization/controls";
import { nativeInstantScript } from "@auth360/ui-localization/instant";
import { passkeyController } from "./passkey-controller";
import { signInPreferencesScript } from "./sign-in-preferences";
import { LoaderCircle } from "lucide-react";
import { publicPath } from "../../lib/base-path";
import { createHash } from "node:crypto";
import { SecretInput, secretVisibilityScript, Textarea } from "@auth360/identity-core-ui";
import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Field, FieldLabel, FieldDescription } from "../../components/ui/field";
import { Input } from "../../components/ui/input";
import { Button } from "../../components/ui/button";
import { fieldType, type Operation } from "../../lib/operations";
import css from "../../styles/app.css?url";
import { ScopeSelection } from "./scope-selection";
import type { ScopeCatalog } from "../../server/scope-catalog.server";

/** Safe display context supplied by the owning server handler, never URL query input. */
export type HostedPresentation = {
  audience: "customer" | "administrator" | "navigation";
  productName?: string;
  signIn?: boolean;
};

export function documentFor(presentation: HostedPresentation): typeof document {
  return (title, children, status, consent, wide, navigation, passkey, administration) =>
    document(
      title,
      children,
      status,
      consent,
      wide,
      navigation,
      passkey,
      administration,
      presentation,
    );
}

export function Document({
  title,
  children,
  consent = false,
  wide = false,
  navigation = false,
  administration = false,
  presentation = { audience: "customer" },
}: {
  title: string;
  children: ReactNode;
  consent?: boolean;
  wide?: boolean;
  navigation?: boolean;
  administration?: boolean;
  presentation?: HostedPresentation;
}) {
  const product = presentation.productName?.trim();
  const administrator = presentation.audience === "administrator" || administration;
  const brand = administrator ? msg("customerIdentity") : product || "Auth360";
  const pageTitle = administrator
    ? msg("customerIdentityPageTitle", { v0: title })
    : product && !title.includes(product)
      ? msg("separatedTextParts", { v0: title, v1: product })
      : title;
  return (
    <html lang={currentLocale()} data-theme="light" data-palette="emerald">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>{pageTitle}</title>
        <link rel="stylesheet" href={css} />
        <link rel="icon" type="image/svg+xml" href={publicPath("/favicon.svg")} />
      </head>
      <body>
        <UIStrings translate={translateKnown}>
          {administration ? (
            children
          ) : (
            <main
              className={
                navigation
                  ? "flex min-h-svh items-center justify-center bg-muted/30 px-6 py-10"
                  : consent
                    ? `${wide ? "agent-consent-page" : "min-h-svh py-8"} flex flex-col items-center justify-center px-4 sm:px-6`
                    : `mx-auto ${wide ? "max-w-5xl" : "max-w-md"} px-6 py-10 sm:py-14`
              }
            >
              {navigation ? (
                <section
                  className="w-full max-w-sm rounded-2xl border bg-card p-8 text-center shadow-sm"
                  aria-labelledby="navigation-title"
                >
                  <header className="mb-6 flex flex-wrap items-center justify-between gap-3 text-left">
                    <div className="inline-flex items-center gap-2 text-sm font-semibold text-muted-foreground">
                      <img
                        src={publicPath("/favicon.svg")}
                        alt=""
                        width="28"
                        height="28"
                        className="shrink-0 rounded-lg"
                      />
                      Auth360
                    </div>
                    <LocaleControls action={publicPath("/locale")} returnTo={currentPath()} />
                  </header>
                  <LoaderCircle
                    aria-hidden="true"
                    className="mx-auto mb-5 size-8 animate-spin text-primary motion-reduce:animate-none"
                  />
                  <h1 id="navigation-title" className="mb-3 text-xl font-semibold tracking-tight">
                    {title}
                  </h1>
                  {children}
                </section>
              ) : consent ? (
                <section
                  aria-labelledby="consent-title"
                  className={`w-full ${wide ? "agent-consent-shell max-w-5xl" : "max-w-lg"} overflow-hidden rounded-2xl border bg-card text-card-foreground shadow-sm`}
                >
                  <header
                    className={`${wide ? "agent-consent-brand" : ""} flex flex-wrap items-center justify-between gap-3 border-b px-5 py-3 sm:px-6`}
                  >
                    <div className="inline-flex min-w-0 items-center gap-3 font-semibold">
                      <span className="rounded-xl bg-primary/10 p-2 text-primary">
                        <img
                          src={publicPath("/favicon.svg")}
                          alt=""
                          width="28"
                          height="28"
                          className="shrink-0 rounded-lg"
                        />
                      </span>
                      <span className="min-w-0 break-words [overflow-wrap:anywhere]">{brand}</span>
                    </div>
                    <LocaleControls action={publicPath("/locale")} returnTo={currentPath()} />
                  </header>
                  <div className={`${wide ? "agent-consent-body" : ""} px-5 py-5 sm:p-6`}>
                    <p className="mb-3 text-xs font-medium uppercase tracking-widest text-muted-foreground">
                      {msg("accessRequest")}
                    </p>
                    <h1
                      id="consent-title"
                      className="break-words text-xl font-semibold tracking-tight"
                    >
                      {title}
                    </h1>
                    {children}
                  </div>
                </section>
              ) : (
                <>
                  <header className="flex flex-wrap items-center justify-between gap-4">
                    <div className="flex min-w-0 items-center gap-2 font-semibold text-primary">
                      <img
                        src={publicPath("/favicon.svg")}
                        alt=""
                        width="28"
                        height="28"
                        className="shrink-0 rounded-lg"
                      />
                      <span className="min-w-0 break-words [overflow-wrap:anywhere]">{brand}</span>
                    </div>
                    <div className="ml-auto">
                      <LocaleControls action={publicPath("/locale")} returnTo={currentPath()} />
                    </div>
                  </header>
                  <h1 className="mt-8 mb-3 break-words text-2xl font-semibold [overflow-wrap:anywhere] sm:text-3xl">
                    {title}
                  </h1>
                  {children}
                </>
              )}
              {!navigation && (
                <footer className="mt-8 text-center text-xs text-muted-foreground">
                  {msg("accord360Product")}
                </footer>
              )}
            </main>
          )}
        </UIStrings>
      </body>
    </html>
  );
}
export function document(
  title: string,
  children: ReactNode,
  status = 200,
  consent = false,
  wide = false,
  navigation = false,
  passkey = false,
  administration = false,
  presentation?: HostedPresentation,
): Response {
  let html =
    "<!doctype html>" +
    renderToStaticMarkup(
      <Document
        title={title}
        consent={consent}
        wide={wide}
        navigation={navigation}
        administration={administration}
        presentation={presentation}
      >
        {children}
      </Document>,
    );
  const hasSecrets = html.includes("data-secret-field");
  const scripts = [
    ...(html.includes("data-locale-auto-submit") ? [nativeLocaleScript] : []),
    ...(html.includes("data-required-message") ? [signInPreferencesScript] : []),
    ...(hasSecrets ? [secretVisibilityScript] : []),
    ...(passkey ? [passkeyController()] : []),
    ...(html.includes("data-viewer-instant") ? [nativeInstantScript] : []),
  ];
  const scriptPolicy = scripts.length
    ? scripts
        .map((script) => `'sha256-${createHash("sha256").update(script).digest("base64")}'`)
        .join(" ")
    : "'none'";
  for (const script of scripts) html = html.replace("</body>", `<script>${script}</script></body>`);
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": `default-src 'self'; script-src ${scriptPolicy}; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'`,
    },
  });
}
export function NativeForm({
  op,
  action,
  csrf,
  params = {},
  hidden = {},
  submit = msg("continue"),
  fieldCopy = {},
  defaults = {},
  scopeCatalog,
  localizeRequired = false,
}: {
  op: Operation;
  action: string;
  csrf: string;
  params?: Record<string, string>;
  hidden?: Record<string, string>;
  submit?: string;
  fieldCopy?: Record<string, { label: string; description: string; type?: "email" | "text" }>;
  defaults?: Record<string, string>;
  scopeCatalog?: ScopeCatalog;
  localizeRequired?: boolean;
}) {
  return (
    <form
      method="post"
      action={action}
      className="my-6 grid gap-5"
      data-required-message={localizeRequired ? msg("pleaseCompleteThisField") : undefined}
    >
      <input type="hidden" name="_csrf" value={csrf} />
      {Object.entries(params).map(([key, value]) => (
        <input key={key} type="hidden" name={`_param_${key}`} value={value} />
      ))}
      {Object.entries(hidden).map(([key, value]) => (
        <input key={key} type="hidden" name={key} value={value} />
      ))}
      {op.fields
        .filter((f) => !(f.name in hidden))
        .map((field) =>
          scopeCatalog && field.name === "scopes" ? (
            <ScopeSelection key={field.name} catalog={scopeCatalog} value={defaults.scopes} />
          ) : (
            <Field key={field.name}>
              <FieldLabel htmlFor={field.name}>
                {fieldCopy[field.name]?.label ??
                  (op.id === "provider_secret" && field.name === "secret"
                    ? msg("clientSecret")
                    : field.label)}
              </FieldLabel>
              {fieldType(field) === "boolean" ? (
                <select
                  id={field.name}
                  name={field.name}
                  defaultValue={defaults[field.name] ?? "false"}
                  aria-describedby={`${field.name}-help${localizeRequired && field.required ? ` ${field.name}-required-error` : ""}`}
                  className="rounded border p-2"
                >
                  <option value="false">{msg("no")}</option>
                  <option value="true">{msg("yes")}</option>
                </select>
              ) : field.options?.length ? (
                <select
                  id={field.name}
                  name={field.name}
                  defaultValue={defaults[field.name] ?? field.options[0]}
                  aria-describedby={`${field.name}-help${localizeRequired && field.required ? ` ${field.name}-required-error` : ""}`}
                  className="rounded border p-2"
                >
                  {field.options.map((option) => (
                    <option key={option} value={option}>
                      {option.replaceAll("_", " ")}
                    </option>
                  ))}
                </select>
              ) : !field.secret && fieldType(field) === "array" ? (
                <Textarea
                  id={field.name}
                  name={field.name}
                  defaultValue={defaults[field.name]}
                  required={field.required}
                  maxLength={40960}
                  rows={3}
                  aria-describedby={`${field.name}-help${localizeRequired && field.required ? ` ${field.name}-required-error` : ""}`}
                />
              ) : field.secret ? (
                <SecretInput
                  id={field.name}
                  name={field.name}
                  label={
                    op.id === "provider_secret" && field.name === "secret"
                      ? msg("clientSecret")
                      : field.label
                  }
                  required={field.required}
                  autoComplete={
                    field.name === "current_password" ||
                    ["admin_login", "customer_login"].includes(op.id)
                      ? "current-password"
                      : "new-password"
                  }
                  aria-describedby={`${field.name}-help${localizeRequired && field.required ? ` ${field.name}-required-error` : ""}`}
                />
              ) : (
                <Input
                  id={field.name}
                  name={field.name}
                  defaultValue={defaults[field.name]}
                  type={
                    fieldCopy[field.name]?.type ??
                    (field.secret
                      ? "password"
                      : fieldType(field) === "integer"
                        ? "number"
                        : field.name === "identifier"
                          ? "email"
                          : "text")
                  }
                  required={field.required}
                  autoComplete={
                    field.name === "identifier"
                      ? ["admin_login", "customer_login"].includes(op.id)
                        ? "username"
                        : "email"
                      : field.name === "current_password"
                        ? "current-password"
                        : field.secret
                          ? "new-password"
                          : "off"
                  }
                  autoCapitalize={field.name === "identifier" ? "none" : undefined}
                  spellCheck={field.name === "identifier" ? false : undefined}
                  aria-describedby={`${field.name}-help${localizeRequired && field.required ? ` ${field.name}-required-error` : ""}`}
                />
              )}
              <FieldDescription id={`${field.name}-help`}>
                {fieldCopy[field.name]?.description ??
                  (op.id === "provider_secret" && field.name === "secret"
                    ? msg("pasteSecretValueFromProviderApplicationRegistrationIt")
                    : field.name === "identifier"
                      ? msg("enterYourEmailAddress")
                      : field.secret
                        ? field.name === "current_password"
                          ? msg("enterYourCurrentPassword")
                          : field.name === "new_password"
                            ? msg("newPasswordHelp")
                            : field.name === "password"
                              ? msg("enterYourPassword")
                              : msg("enterCredentialSecurelyItWillNotBeShown")
                        : field.description)}
              </FieldDescription>
              {localizeRequired && field.required && (
                <p
                  id={`${field.name}-required-error`}
                  data-required-error
                  hidden
                  role="alert"
                  className="text-sm text-destructive"
                >
                  {msg("pleaseCompleteThisField")}
                </p>
              )}
            </Field>
          ),
        )}
      <Button type="submit">{submit}</Button>
    </form>
  );
}

/** Completes a trusted API-owned navigation without relaxing form-action for login forms. */
export function externalNavigation(destination: string): Response {
  const target = new URL(destination);
  if (!["http:", "https:"].includes(target.protocol) || target.username || target.password)
    throw new Error(msg("invalidTrustedNavigation"));
  return document(
    msg("continuingSecurely"),
    <>
      <meta httpEquiv="refresh" content={`0;url=${target.href}`} />
      <p className="mb-6 text-sm text-muted-foreground" role="status">
        {msg("takingYouToNextStepYouLlContinue")}
      </p>
      <Button asChild className="w-full">
        <a href={target.href}>{msg("continue")}</a>
      </Button>
      <p className="mt-3 text-xs text-muted-foreground">{msg("ifYouRemainHereChooseContinue")}</p>
    </>,
    200,
    false,
    false,
    true,
  );
}
