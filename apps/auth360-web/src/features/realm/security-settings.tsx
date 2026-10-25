import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { FieldGroup } from "@auth360/identity-core-ui/components/field";
import {
  TextField,
  ChoiceField,
  BooleanField,
} from "@auth360/identity-core-ui/components/form-fields";
import { Button } from "@auth360/identity-core-ui/components/button";
import type { ClientScope } from "@/lib/client-schema";
import { realmSecurityInput } from "@/lib/realm-schema";
import { getRealm, updateRealmSecurity } from "@/server/realm.functions";
export function RealmSecuritySettings({
  scope,
  realm,
}: {
  scope: ClientScope;
  realm: Awaited<ReturnType<typeof getRealm>>["summary"]["realm"];
}) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const security = realm.security;
  const form = useForm({
    defaultValues: {
      oidc_enabled: security.oidc_enabled ?? false,
      access_token_ttl_seconds: security.access_token_ttl_seconds ?? 900,
      refresh_token_ttl_seconds: security.refresh_token_ttl_seconds ?? 1_209_600,
      agent_token_ttl_seconds: security.agent_token_ttl_seconds ?? 300,
      authorization_code_ttl_seconds: security.authorization_code_ttl_seconds ?? 60,
      refresh_token_rotation: security.refresh_token_rotation ?? true,
      dpop_policy: security.dpop_policy ?? "optional",
    },
    validators: { onChange: realmSecurityInput },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await updateRealmSecurity({
          data: { scope, revision: realm.revision, input: value },
        });
        setMessage(result.error ?? "Security configuration saved.");
        if (!result.error) await router.invalidate();
      } catch {
        setMessage("Unable to save Realm security. Try again.");
      }
    },
  });
  const lifetimes = {
    access_token_ttl_seconds: ["Access Token Lifetime (Seconds)", 60, 3600],
    refresh_token_ttl_seconds: ["Refresh Token Lifetime (Seconds)", 300, 31_536_000],
    agent_token_ttl_seconds: ["Agent Token Lifetime (Seconds)", 30, 600],
    authorization_code_ttl_seconds: ["Authorization Code Lifetime (Seconds)", 30, 300],
  } as const;
  return (
    <section className="max-w-2xl space-y-5 rounded-xl border bg-card p-6">
      <h2 className="text-xl font-semibold">Realm Security</h2>
      <p>
        Choose token lifetimes, enable OpenID Connect for your applications, and configure token
        protection.
      </p>
      <form
        className="space-y-5"
        onSubmit={(event) => {
          event.preventDefault();
          void form.handleSubmit();
        }}
      >
        <FieldGroup>
          {(Object.keys(lifetimes) as Array<keyof typeof lifetimes>).map((name) => (
            <form.Field key={name} name={name}>
              {(field) => (
                <TextField
                  label={lifetimes[name][0]}
                  type="number"
                  min={lifetimes[name][1]}
                  max={lifetimes[name][2]}
                  step={1}
                  value={Number.isNaN(field.state.value) ? "" : field.state.value}
                  onChange={(event) => field.handleChange(event.target.valueAsNumber)}
                  onBlur={field.handleBlur}
                  errors={field.state.meta.errors}
                />
              )}
            </form.Field>
          ))}
          <form.Field name="dpop_policy">
            {(field) => (
              <ChoiceField
                label="DPoP Policy"
                value={field.state.value}
                onChange={(value) => field.handleChange(value as typeof field.state.value)}
                options={[
                  ["optional", "Optional"],
                  ["required_for_agents", "Required for Agents"],
                  ["required", "Required"],
                ]}
                errors={field.state.meta.errors}
              />
            )}
          </form.Field>
          <form.Field name="refresh_token_rotation">
            {(field) => (
              <BooleanField
                label="Refresh Token Rotation (Required)"
                value={field.state.value}
                onChange={field.handleChange}
                errors={field.state.meta.errors}
              />
            )}
          </form.Field>
          <form.Field name="oidc_enabled">
            {(field) => (
              <BooleanField
                label="Enable OIDC"
                value={field.state.value}
                onChange={field.handleChange}
              />
            )}
          </form.Field>
        </FieldGroup>
        {message && <p role="status">{message}</p>}
        <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
          {([canSubmit, pending]) => (
            <Button disabled={!canSubmit || pending} type="submit">
              {pending ? "Saving…" : "Save Realm Security"}
            </Button>
          )}
        </form.Subscribe>
      </form>
    </section>
  );
}
