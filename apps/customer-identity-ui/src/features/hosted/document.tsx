import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Field, FieldLabel, FieldDescription } from "../../components/ui/field";
import { Input } from "../../components/ui/input";
import { Button } from "../../components/ui/button";
import { fieldType, type Operation } from "../../lib/operations";
import css from "../../styles/app.css?url";
export function Document({ title, children }: { title: string; children: ReactNode }) {
  return (
    <html lang="en" data-theme="light" data-palette="emerald">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>{`${title} · Customer Identity`}</title>
        <link rel="stylesheet" href={css} />
      </head>
      <body>
        <main className="mx-auto max-w-xl px-6 py-14">
          <a className="font-semibold text-primary" href="/">
            Customer Identity
          </a>
          <h1 className="mt-8 mb-3 text-3xl font-semibold">{title}</h1>
          {children}
        </main>
      </body>
    </html>
  );
}
export function document(title: string, children: ReactNode, status = 200): Response {
  return new Response(
    "<!doctype html>" + renderToStaticMarkup(<Document title={title}>{children}</Document>),
    {
      status,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy":
          "default-src 'self'; script-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'",
      },
    },
  );
}
export function NativeForm({
  op,
  action,
  csrf,
  params = {},
  hidden = {},
  submit = "Continue",
}: {
  op: Operation;
  action: string;
  csrf: string;
  params?: Record<string, string>;
  hidden?: Record<string, string>;
  submit?: string;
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
        .map((field) => (
          <Field key={field.name}>
            <FieldLabel htmlFor={field.name}>{field.label}</FieldLabel>
            {fieldType(field) === "boolean" ? (
              <select id={field.name} name={field.name} className="rounded border p-2">
                <option value="false">No</option>
                <option value="true">Yes</option>
              </select>
            ) : (
              <Input
                id={field.name}
                name={field.name}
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
                  field.name === "current_password"
                    ? "current-password"
                    : field.secret
                      ? "new-password"
                      : "off"
                }
                aria-describedby={`${field.name}-help`}
              />
            )}
            <FieldDescription id={`${field.name}-help`}>
              {field.name === "identifier"
                ? "Enter your email address."
                : field.secret
                  ? field.name === "current_password"
                    ? "Enter your current password."
                    : field.name === "new_password"
                      ? "Choose a new password."
                      : field.name === "password"
                        ? "Enter your password."
                        : "Enter the credential securely. It will not be shown again."
                  : field.description}
            </FieldDescription>
          </Field>
        ))}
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
    "Continuing…",
    <>
      <meta httpEquiv="refresh" content={`0;url=${target.href}`} />
      <p>Continuing to the application.</p>
      <a href={target.href}>Continue</a>
    </>,
  );
}
