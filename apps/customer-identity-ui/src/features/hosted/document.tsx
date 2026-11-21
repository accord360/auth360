import { passkeyController } from "./passkey-controller";
import { LoaderCircle, ShieldCheck } from "lucide-react";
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
export function Document({
  title,
  children,
  consent = false,
  wide = false,
  navigation = false,
  administration = false,
}: {
  title: string;
  children: ReactNode;
  consent?: boolean;
  wide?: boolean;
  navigation?: boolean;
  administration?: boolean;
}) {
  return (
    <html lang="en" data-theme="light" data-palette="emerald">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>{`${title} · Customer Identity`}</title>
        <link rel="stylesheet" href={css} />
        <link rel="icon" type="image/svg+xml" href={publicPath("/favicon.svg")} />
      </head>
      <body>
        {administration ? (
          children
        ) : (
          <main
            className={
              navigation
                ? "flex min-h-svh items-center justify-center bg-muted/30 px-6 py-10"
                : consent
                  ? `${wide ? "agent-consent-page" : "min-h-svh py-8"} flex flex-col items-center justify-center px-4 sm:px-6`
                  : `mx-auto ${wide ? "max-w-5xl" : "max-w-xl"} px-6 py-14`
            }
          >
            {navigation ? (
              <section
                className="w-full max-w-sm rounded-2xl border bg-card p-8 text-center shadow-sm"
                aria-labelledby="navigation-title"
              >
                <div className="mb-6 inline-flex items-center gap-2 text-sm font-semibold text-muted-foreground">
                  <ShieldCheck aria-hidden="true" className="size-5 text-primary" />
                  Auth360
                </div>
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
                <div className={`${wide ? "agent-consent-brand" : ""} border-b px-5 py-3 sm:px-6`}>
                  <a
                    href={publicPath("/")}
                    className="inline-flex items-center gap-3 rounded-md font-semibold focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring"
                  >
                    <span className="rounded-xl bg-primary/10 p-2 text-primary">
                      <ShieldCheck aria-hidden="true" className="size-6" />
                    </span>
                    <span>
                      Auth360
                      <span className="block text-xs font-normal text-muted-foreground">
                        Customer Identity
                      </span>
                    </span>
                  </a>
                </div>
                <div className={`${wide ? "agent-consent-body" : ""} px-5 py-5 sm:p-6`}>
                  <p className="mb-3 text-xs font-medium uppercase tracking-widest text-muted-foreground">
                    Access request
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
                <a className="font-semibold text-primary" href={publicPath("/")}>
                  Customer Identity
                </a>
                <h1 className="mt-8 mb-3 text-3xl font-semibold">{title}</h1>
                {children}
              </>
            )}
          </main>
        )}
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
      >
        {children}
      </Document>,
    );
  const hasSecrets = html.includes("data-secret-field");
  const scripts = [
    ...(hasSecrets ? [secretVisibilityScript] : []),
    ...(passkey ? [passkeyController] : []),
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
  submit = "Continue",
  fieldCopy = {},
  defaults = {},
  scopeCatalog,
}: {
  op: Operation;
  action: string;
  csrf: string;
  params?: Record<string, string>;
  hidden?: Record<string, string>;
  submit?: string;
  fieldCopy?: Record<string, { label: string; description: string }>;
  defaults?: Record<string, string>;
  scopeCatalog?: ScopeCatalog;
}) {
  return (
    <form method="post" action={action} className="my-6 grid gap-5">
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
                    ? "Client secret"
                    : field.label)}
              </FieldLabel>
              {fieldType(field) === "boolean" ? (
                <select
                  id={field.name}
                  name={field.name}
                  defaultValue={defaults[field.name] ?? "false"}
                  aria-describedby={`${field.name}-help`}
                  className="rounded border p-2"
                >
                  <option value="false">No</option>
                  <option value="true">Yes</option>
                </select>
              ) : field.options?.length ? (
                <select
                  id={field.name}
                  name={field.name}
                  defaultValue={defaults[field.name] ?? field.options[0]}
                  aria-describedby={`${field.name}-help`}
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
                  aria-describedby={`${field.name}-help`}
                />
              ) : field.secret ? (
                <SecretInput
                  id={field.name}
                  name={field.name}
                  label={
                    op.id === "provider_secret" && field.name === "secret"
                      ? "Client secret"
                      : field.label
                  }
                  required={field.required}
                  autoComplete={
                    field.name === "current_password" ||
                    ["admin_login", "customer_login"].includes(op.id)
                      ? "current-password"
                      : "new-password"
                  }
                  aria-describedby={`${field.name}-help`}
                />
              ) : (
                <Input
                  id={field.name}
                  name={field.name}
                  defaultValue={defaults[field.name]}
                  type={
                    field.secret
                      ? "password"
                      : fieldType(field) === "integer"
                        ? "number"
                        : field.name === "identifier"
                          ? "email"
                          : "text"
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
                  aria-describedby={`${field.name}-help`}
                />
              )}
              <FieldDescription id={`${field.name}-help`}>
                {fieldCopy[field.name]?.description ??
                  (op.id === "provider_secret" && field.name === "secret"
                    ? "Paste the secret value from the provider’s application registration. It will not be returned or displayed."
                    : field.name === "identifier"
                      ? "Enter your email address."
                      : field.secret
                        ? field.name === "current_password"
                          ? "Enter your current password."
                          : field.name === "new_password"
                            ? "Choose a new password."
                            : field.name === "password"
                              ? "Enter your password."
                              : "Enter the credential securely. It will not be shown again."
                        : field.description)}
              </FieldDescription>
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
    throw new Error("Invalid trusted navigation");
  return document(
    "Continuing securely",
    <>
      <meta httpEquiv="refresh" content={`0;url=${target.href}`} />
      <p className="mb-6 text-sm text-muted-foreground" role="status">
        Taking you to the next step. You’ll continue automatically.
      </p>
      <Button asChild className="w-full">
        <a href={target.href}>Continue</a>
      </Button>
      <p className="mt-3 text-xs text-muted-foreground">If you remain here, choose Continue.</p>
    </>,
    200,
    false,
    false,
    true,
  );
}
