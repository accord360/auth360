import { Plus, ArrowLeft, ExternalLink, ShieldCheck } from "lucide-react";
import { ConsoleShell } from "@/components/console-shell";
import { Button } from "@auth360/identity-core-ui/components/button";
import { Input } from "@auth360/identity-core-ui/components/input";
import { Badge } from "@auth360/identity-core-ui/components/badge";
import { Field, FieldLabel, FieldDescription } from "@auth360/identity-core-ui/components/field";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { realmHref } from "@/lib/client-schema";
import type { getRealmProviders } from "@/server/providers.functions";

type Data = Awaited<ReturnType<typeof getRealmProviders>>;
export function RealmProvidersPage({
  data,
  providerId,
  error,
}: {
  data: Data;
  providerId?: string;
  error?: string;
}) {
  const base = `${realmHref({ tenantId: data.tenantId, realmId: data.summary.realm.id })}/login-providers`;
  const current = data.providers.find((p) => p.id === providerId);
  const editing = Boolean(providerId);
  return (
    <ConsoleShell data={data.console}>
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          {editing && (
            <a
              href={base}
              className="inline-flex items-center gap-2 text-sm text-muted-foreground hover:text-foreground"
            >
              <ArrowLeft className="size-4" />
              Sign-in providers
            </a>
          )}
          <h1 className="text-3xl font-semibold tracking-tight">
            {editing
              ? current
                ? `Configure ${current.name}`
                : "Add a sign-in provider"
              : "Sign-in providers"}
          </h1>
          <p className="max-w-2xl text-muted-foreground">
            Choose how people sign in to {data.summary.realm.name}. Connect Google, Microsoft, or
            another OpenID Connect provider.
          </p>
        </div>
        {!editing && (
          <Button asChild>
            <a href={`${base}/new`}>
              <Plus className="size-4" />
              Add provider
            </a>
          </Button>
        )}
      </header>
      {providerId && providerId !== "new" && !current ? (
        <p role="alert">
          This provider is unavailable. <a href={base}>Return to providers</a>
        </p>
      ) : editing ? (
        <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,2fr)_minmax(16rem,1fr)]">
          <form
            method="post"
            action={`${base}/${providerId}`}
            className="space-y-8 rounded-xl border bg-card p-6 sm:p-8"
          >
            {error && (
              <p
                role="alert"
                className="rounded-lg border border-destructive p-4 text-sm text-destructive"
              >
                {error === "storage_unavailable"
                  ? "Provider secret storage is unavailable. Check the API encryption configuration and restart the API before trying again."
                  : "The provider could not be saved. Check the issuer and client details, then try again. Re-enter the client secret if needed."}
              </p>
            )}
            <input type="hidden" name="expected_revision" value={current?.revision ?? 0} />
            <section className="space-y-5">
              <div>
                <h2 className="text-lg font-semibold">1. Choose your provider</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  The name appears on your application's sign-in page.
                </p>
              </div>
              <Field>
                <FieldLabel htmlFor="provider-name">Display name</FieldLabel>
                <Input
                  id="provider-name"
                  name="name"
                  defaultValue={current?.name}
                  placeholder="Google"
                  maxLength={120}
                  required
                />
              </Field>
              {current ? (
                <p className="text-sm">
                  Provider type: <Badge variant="secondary">{current.kind}</Badge>
                </p>
              ) : (
                <Field>
                  <FieldLabel htmlFor="provider-kind">Provider type</FieldLabel>
                  <select
                    id="provider-kind"
                    name="kind"
                    defaultValue="google"
                    className="h-10 w-full rounded-md border border-input bg-background px-3 text-sm focus-visible:outline-2 focus-visible:outline-ring"
                  >
                    <option value="google">Google</option>
                    <option value="microsoft">Microsoft</option>
                    <option value="custom">Other OpenID Connect provider</option>
                  </select>
                </Field>
              )}
              <Field>
                <FieldLabel htmlFor="provider-issuer">Issuer URL</FieldLabel>
                <Input
                  id="provider-issuer"
                  name="issuer"
                  type="url"
                  defaultValue={current?.issuer}
                  placeholder="https://accounts.google.com"
                  readOnly={Boolean(current)}
                  required
                  maxLength={2048}
                />
                <FieldDescription>
                  Google: https://accounts.google.com. For Microsoft, use your tenant-specific
                  issuer ending in /v2.0. Other providers publish this in their OpenID Connect
                  configuration.
                </FieldDescription>
              </Field>
            </section>
            <section className="space-y-5 border-t pt-6">
              <div>
                <h2 className="text-lg font-semibold">2. Connect your OAuth application</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Create a web OAuth application in your provider's console, register this redirect
                  URL, then copy its credentials below.
                </p>
              </div>
              <div className="space-y-2 rounded-lg border bg-muted/40 p-4">
                <p className="text-sm font-medium">Authorized redirect URI</p>
                <CopyValue value={data.callback} label="Provider callback URL" />
              </div>
              <Field>
                <FieldLabel htmlFor="provider-client">Client ID</FieldLabel>
                <Input
                  id="provider-client"
                  name="client_id"
                  defaultValue={current?.client_id}
                  readOnly={Boolean(current)}
                  required
                  maxLength={512}
                />
                <FieldDescription>
                  Copy this from the OAuth application you created with your provider. Issuer and
                  client ID cannot change after creation.
                </FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="provider-secret">Client secret</FieldLabel>
                <Input
                  id="provider-secret"
                  name="client_secret"
                  type="password"
                  autoComplete="new-password"
                  maxLength={8192}
                />
                <FieldDescription>
                  {current
                    ? "Leave blank to keep the saved secret."
                    : "Use the secret from your provider's web OAuth application. Public clients may omit it."}{" "}
                  Stored encrypted and never displayed.
                </FieldDescription>
              </Field>
            </section>
            <section className="space-y-5 border-t pt-6">
              <h2 className="text-lg font-semibold">3. Set sign-in availability</h2>
              <Field orientation="horizontal" className="items-start rounded-lg border p-4">
                <input
                  className="mt-1 size-4 shrink-0 accent-primary"
                  id="provider-enabled"
                  type="checkbox"
                  name="enabled"
                  defaultChecked={current?.enabled}
                />
                <div className="space-y-1">
                  <FieldLabel htmlFor="provider-enabled">Enable sign-in</FieldLabel>
                  <FieldDescription>
                    Show this provider on the Realm's hosted sign-in page. Disabling it revokes
                    sessions authenticated through it.
                  </FieldDescription>
                </div>
              </Field>
              <Field orientation="horizontal" className="items-start rounded-lg border p-4">
                <input
                  className="mt-1 size-4 shrink-0 accent-primary"
                  id="provider-signup"
                  type="checkbox"
                  name="allow_signup"
                  defaultChecked={current?.allow_signup}
                />
                <div className="space-y-1">
                  <FieldLabel htmlFor="provider-signup">Allow new accounts</FieldLabel>
                  <FieldDescription>
                    Create a Realm account for new people with a verified email. Existing users must
                    link their provider from account settings. Application access and API scopes are
                    granted separately.
                  </FieldDescription>
                </div>
              </Field>
            </section>
            <div className="flex flex-wrap gap-3 border-t pt-6">
              <Button type="submit">{current ? "Save changes" : "Create provider"}</Button>
              <Button asChild variant="outline">
                <a href={base}>Cancel</a>
              </Button>
            </div>
          </form>
          <aside className="space-y-5 rounded-xl border bg-card p-6">
            <h2 className="font-semibold">Provider setup checklist</h2>
            <ol className="list-decimal space-y-4 pl-5 text-sm text-muted-foreground">
              <li>Create a web OAuth application in your provider console.</li>
              <li>Register the exact redirect URI shown here.</li>
              <li>Copy the client ID and secret, then enable sign-in.</li>
              <li>Allow new accounts if people should be able to join through this provider.</li>
            </ol>
            <a
              className="inline-flex items-center gap-2 text-sm underline underline-offset-4"
              href="https://console.cloud.google.com/auth/clients"
              target="_blank"
              rel="noreferrer"
            >
              Google Cloud console
              <ExternalLink className="size-3" />
            </a>
            <div className="space-y-2 border-t pt-5">
              <h3 className="font-medium">After saving</h3>
              <p className="text-sm text-muted-foreground">
                Open your OAuth Client and use Run This Flow in a private browser window. Choose
                this provider, then complete sign-in and consent.
              </p>
              <p className="text-sm text-muted-foreground">
                The Realm user also needs access to that client and a role granting any requested
                API scopes.
              </p>
            </div>
          </aside>
        </div>
      ) : (
        <>
          {data.providers.length ? (
            <div className="grid gap-4 md:grid-cols-2">
              {data.providers.map((p) => (
                <section key={p.id} className="space-y-4 rounded-xl border bg-card p-6">
                  <div className="flex items-center justify-between gap-3">
                    <h2 className="text-lg font-semibold">
                      <a href={`${base}/${p.id}`} className="hover:underline">
                        {p.name}
                      </a>
                    </h2>
                    <Badge variant={p.enabled ? "default" : "secondary"}>
                      {p.enabled ? "Enabled" : "Disabled"}
                    </Badge>
                  </div>
                  <p className="break-all text-sm text-muted-foreground">{p.issuer}</p>
                  <p className="text-sm">
                    New accounts {p.allow_signup ? "allowed" : "not allowed"}
                  </p>
                  <Button asChild variant="outline">
                    <a href={`${base}/${p.id}`}>Configure provider</a>
                  </Button>
                </section>
              ))}
            </div>
          ) : (
            <section className="flex flex-col items-center gap-4 rounded-xl border border-dashed bg-card px-6 py-12 text-center">
              <ShieldCheck className="size-10 text-muted-foreground" />
              <h2 className="text-xl font-semibold">Connect your first sign-in provider</h2>
              <p className="max-w-lg text-muted-foreground">
                Let people use an existing Google, Microsoft, or OpenID Connect account to sign in.
                You'll need an OAuth client ID and secret from that provider.
              </p>
              <Button asChild>
                <a href={`${base}/new`}>
                  <Plus className="size-4" />
                  Set up a provider
                </a>
              </Button>
            </section>
          )}
          <section className="space-y-2 rounded-xl border bg-card p-6">
            <h2 className="font-semibold">
              Providers authenticate people. Applications control access.
            </h2>
            <p className="max-w-3xl text-sm text-muted-foreground">
              After connecting a provider, configure your OAuth Client, grant Realm users access,
              and assign roles for the API scopes they need. Then test the complete flow from the
              client's detail page.
            </p>
            <Button asChild variant="outline">
              <a
                href={`${realmHref({ tenantId: data.tenantId, realmId: data.summary.realm.id })}/clients`}
              >
                View OAuth Clients
              </a>
            </Button>
          </section>
        </>
      )}
    </ConsoleShell>
  );
}
