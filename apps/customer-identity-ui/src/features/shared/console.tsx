import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { ShieldCheck, Users, ArrowUpRight, ChevronRight, Copy } from "lucide-react";
import { Field, FieldLabel, FieldDescription, FieldError } from "../../components/ui/field";
import { Input } from "../../components/ui/input";
import { Button } from "../../components/ui/button";
import { operation, fieldType, bodySchema, displayName } from "../../lib/operations";
import { submitAction } from "../../server/console.functions";
import type { Action, Page } from "../../server/console.server";

function scalar(value: unknown): string {
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean"
    ? String(value)
    : "";
}
function Value({ value }: { value: unknown }) {
  if (value === null || value === undefined)
    return <span className="text-muted-foreground">—</span>;
  if (typeof value === "boolean") return <span>{value ? "Yes" : "No"}</span>;
  if (Array.isArray(value))
    return (
      <ul className="grid gap-2">
        {value.map((v, i) => (
          <li key={i}>
            <Value value={v} />
          </li>
        ))}
      </ul>
    );
  if (typeof value === "object")
    return (
      <dl className="grid gap-3">
        {Object.entries(value)
          .filter(([k]) => !k.startsWith("__"))
          .map(([k, v]) => (
            <div key={k} className="grid gap-1 sm:grid-cols-[12rem_1fr]">
              <dt className="text-muted-foreground">{displayName(k)}</dt>
              <dd className="break-all">
                <Value value={v} />
              </dd>
            </div>
          ))}
      </dl>
    );
  return <span className="break-all">{scalar(value)}</span>;
}
function CopyValue({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      variant="ghost"
      size="sm"
      onClick={async () => {
        await navigator.clipboard.writeText(value);
        setCopied(true);
      }}
      aria-label="Copy identifier"
    >
      <Copy size={14} />
      {copied ? "Copied" : "Copy"}
    </Button>
  );
}
function EditForm({ action, csrf, onDone }: { action: Action; csrf: string; onDone: () => void }) {
  const op = operation(action.id),
    [error, setError] = useState<string>();
  const initial: Record<string, unknown> = {};
  for (const f of op.fields)
    initial[f.name] =
      action.defaults[f.name] ??
      (fieldType(f) === "boolean"
        ? f.name === "require_pkce"
        : fieldType(f) === "array"
          ? []
          : fieldType(f) === "integer"
            ? f.required
              ? 0
              : ""
            : "");
  const form = useForm({
    defaultValues: initial,
    validators: { onSubmit: bodySchema(op) },
    onSubmit: async ({ value }) => {
      const result = await submitAction({
        data: { id: action.id, params: action.params, body: value, csrf },
      });
      if (result.ok) onDone();
      else setError(result.error);
    },
  });
  return (
    <form
      className="grid gap-5 my-5"
      onSubmit={(e) => {
        e.preventDefault();
        void form.handleSubmit();
      }}
    >
      {op.fields
        .filter((f) => f.name !== "expected_revision")
        .map((f) => (
          <form.Field key={f.name} name={f.name}>
            {(field) => (
              <Field data-invalid={field.state.meta.errors.length > 0}>
                <FieldLabel htmlFor={`${action.id}-${f.name}`}>{f.label}</FieldLabel>
                {fieldType(f) === "boolean" ? (
                  <select
                    id={`${action.id}-${f.name}`}
                    value={scalar(field.state.value)}
                    onChange={(e) => field.handleChange(e.target.value === "true")}
                    className="border rounded px-3 py-2"
                  >
                    <option value="false">No</option>
                    <option value="true">Yes</option>
                  </select>
                ) : f.options?.length ? (
                  <select
                    id={`${action.id}-${f.name}`}
                    value={scalar(field.state.value)}
                    onChange={(e) => field.handleChange(e.target.value)}
                    className="border rounded px-3 py-2"
                  >
                    <option value="">Choose…</option>
                    {f.options.map((v) => (
                      <option key={v}>{v}</option>
                    ))}
                  </select>
                ) : fieldType(f) === "array" ? (
                  <textarea
                    id={`${action.id}-${f.name}`}
                    className="border rounded p-3"
                    value={(field.state.value as string[]).join("\n")}
                    onChange={(e) => field.handleChange(e.target.value.split("\n").filter(Boolean))}
                  />
                ) : (
                  <Input
                    id={`${action.id}-${f.name}`}
                    value={scalar(field.state.value ?? "")}
                    type={fieldType(f) === "integer" ? "number" : "text"}
                    onBlur={field.handleBlur}
                    onChange={(e) =>
                      field.handleChange(
                        fieldType(f) === "integer" ? Number(e.target.value) : e.target.value,
                      )
                    }
                    aria-invalid={field.state.meta.errors.length > 0}
                  />
                )}
                <FieldDescription>
                  {f.description}
                  {fieldType(f) === "array" ? " Enter one value per line." : ""}
                </FieldDescription>
                <FieldError
                  errors={field.state.meta.errors.map((e) => ({
                    message: typeof e === "string" ? e : (e as { message?: string })?.message,
                  }))}
                />
              </Field>
            )}
          </form.Field>
        ))}
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      <form.Subscribe selector={(s) => s.isSubmitting}>
        {(pending) => (
          <Button type="submit" disabled={pending}>
            {pending ? "Saving…" : action.label}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
function ActionControl({ action, csrf }: { action: Action; csrf: string }) {
  const router = useRouter();
  if (action.native)
    return (
      <a
        className="inline-flex border rounded px-3 py-2 text-sm"
        href={`/native/${action.id}?${new URLSearchParams({ ...action.params, ...(action.defaults.expected_revision ? { revision: scalar(action.defaults.expected_revision) } : {}) })}`}
      >
        {action.label}
        <ArrowUpRight size={14} />
      </a>
    );
  return (
    <details className="border rounded-lg px-4 py-3">
      <summary className="cursor-pointer font-medium">{action.label}</summary>
      <EditForm
        action={action}
        csrf={csrf}
        onDone={() => {
          void router.invalidate();
        }}
      />
    </details>
  );
}
export function Console({ page }: { page: Page }) {
  const object = (page.data ?? {}) as Record<string, unknown>,
    items = Array.isArray(object.items) ? (object.items as Record<string, unknown>[]) : undefined;
  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="border-b px-6 py-4 flex flex-wrap items-center justify-between gap-4">
        <a href="/" className="font-semibold flex gap-2 items-center">
          <ShieldCheck size={22} />
          Customer Identity
        </a>
        <span className="text-sm text-muted-foreground">
          {page.admin ? "Administration" : "My account"}
        </span>
        <a
          href={`/native/${page.admin ? "admin_logout" : "customer_logout"}${page.directory && !page.admin ? "?identity_directory_id=" + page.directory : ""}`}
          className="text-sm underline"
        >
          Sign out
        </a>
      </header>
      <div className="mx-auto max-w-7xl grid md:grid-cols-[15rem_1fr]">
        <aside className="p-6 border-r">
          <nav aria-label="Main navigation" className="grid gap-1">
            {page.navigation.map((link) => (
              <a
                key={link.href}
                href={link.href}
                aria-current={link.href === page.path ? "page" : undefined}
                className={`rounded px-3 py-2 capitalize hover:bg-muted ${link.href === page.path ? "bg-primary text-primary-foreground" : ""}`}
              >
                {link.label}
              </a>
            ))}
          </nav>
          <form action="/theme" method="post" className="mt-8 grid gap-3">
            <input type="hidden" name="_csrf" value={page.csrf} />
            <input type="hidden" name="context" value={page.admin ? "admin" : page.directory} />
            <Field>
              <FieldLabel htmlFor="mode">Appearance</FieldLabel>
              <select id="mode" name="mode" className="border rounded p-2">
                <option value="light">Light</option>
                <option value="dark">Dark</option>
              </select>
            </Field>
            <Field>
              <FieldLabel htmlFor="palette">Accent</FieldLabel>
              <select id="palette" name="palette" className="border rounded p-2">
                {["emerald", "indigo", "amber", "slate"].map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
            </Field>
            <Button variant="outline">Apply theme</Button>
          </form>
        </aside>
        <main className="p-6 md:p-10 min-w-0">
          <div className="flex items-center gap-2 text-sm text-muted-foreground mb-5">
            <Users size={16} />
            {page.admin ? "Workspace administration" : "Personal workspace"}
            <ChevronRight size={14} />
            <span className="capitalize">{page.title}</span>
          </div>
          <h1 className="text-3xl font-semibold capitalize mb-8">{page.title}</h1>
          {page.filters.length > 0 && (
            <form method="get" action={page.path} className="grid gap-4 mb-6">
              {page.filters.map((key) => (
                <Field key={key}>
                  <FieldLabel htmlFor={`filter-${key}`}>{displayName(key)}</FieldLabel>
                  <Input id={`filter-${key}`} name={key} defaultValue={page.query[key] ?? ""} />
                </Field>
              ))}
              <Button>Apply filter</Button>
            </form>
          )}
          {items ? (
            <div className="grid gap-4">
              {items.length === 0 ? (
                <section className="border rounded-xl p-10 text-center">
                  <h2 className="font-medium">Nothing here yet</h2>
                  <p className="text-muted-foreground mt-2">
                    New items will appear here when they are created.
                  </p>
                </section>
              ) : (
                items.map((row, i) => (
                  <article
                    key={scalar(row.id ?? row.user_id ?? i)}
                    className="bg-card border rounded-xl p-5"
                  >
                    <div className="flex justify-between items-start gap-4 mb-4">
                      <h2 className="font-semibold">
                        {scalar(
                          row.name ??
                            row.display_name ??
                            row.identifier ??
                            row.id ??
                            row.user_id ??
                            "Record",
                        )}
                      </h2>
                      {typeof row.id === "string" && <CopyValue value={row.id} />}
                    </div>
                    <Value value={row} />
                    {typeof row.__href === "string" && (
                      <a className="inline-flex mt-4 text-primary underline" href={row.__href}>
                        View details <ArrowUpRight size={16} />
                      </a>
                    )}
                    <div className="grid gap-2 mt-4">
                      {Array.isArray(row.__actions) &&
                        (row.__actions as Action[]).map((a, j) => (
                          <ActionControl key={`${a.id}-${j}`} action={a} csrf={page.csrf} />
                        ))}
                    </div>
                  </article>
                ))
              )}
            </div>
          ) : (
            <section className="bg-card border rounded-xl p-6">
              <Value value={page.data} />
            </section>
          )}
          {typeof object.next_cursor === "string" && (
            <a
              className="inline-block border rounded px-4 py-2 my-5"
              href={`${page.path}?${new URLSearchParams({ ...page.query, cursor: object.next_cursor })}`}
            >
              Next page
            </a>
          )}
          {page.providers.map((provider) => (
            <form
              key={provider.id}
              method="post"
              action={`/identity-directories/${page.directory}/external/${provider.id}/link`}
              className="my-4"
            >
              <input type="hidden" name="_csrf" value={page.browserCsrf} />
              <Button>Link {provider.name}</Button>
            </form>
          ))}
          <section aria-label="Available actions" className="grid gap-3 mt-8">
            {page.actions.map((a) => (
              <ActionControl key={a.id} action={a} csrf={page.csrf} />
            ))}
          </section>
        </main>
      </div>
    </div>
  );
}
