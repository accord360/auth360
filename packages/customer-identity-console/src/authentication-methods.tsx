import { useRef } from "react";
import { useForm } from "@tanstack/react-form";
import { z } from "zod";
import {
  Panel,
  Field,
  FieldLabel,
  FieldDescription,
  FieldError,
  Button,
  StatusBadge,
} from "@auth360/identity-core-ui";
import type { Page } from "./models";
import { record } from "./presentation";

/** Non-secret policy editing; submission navigates to the host's native safety preview. */
export function AuthenticationMethods({ page, nativeBase }: { page: Page; nativeBase: string }) {
  const current = record(page.data);
  const action = page.actions.find((item) => item.id === "passkey_policy_preview");
  const nativeForm = useRef<HTMLFormElement>(null);
  const form = useForm({
    defaultValues: {
      allow_passwords:
        page.query.allow_passwords ?? (current.passwords_allowed === true ? "true" : "false"),
      allow_passkeys:
        page.query.allow_passkeys ?? (current.passkeys_allowed === true ? "true" : "false"),
      require_passkey:
        page.query.require_passkey ?? (current.passkey_required === true ? "true" : "false"),
    },
    validators: {
      onSubmit: z.object({
        allow_passwords: z.enum(["true", "false"]),
        allow_passkeys: z.enum(["true", "false"]),
        require_passkey: z.enum(["true", "false"]),
      }),
    },
    onSubmit: () => {
      nativeForm.current?.submit();
    },
  });
  const fields = [
    [
      "allow_passwords",
      "Allow passwords",
      "Customers can create accounts and sign in with a password when passkeys are not required. Existing passwords are preserved when disabled.",
    ],
    [
      "allow_passkeys",
      "Allow passkeys",
      "Offer passkey signup and sign-in. Allowing passkeys does not require customers to enroll one.",
    ],
    [
      "require_passkey",
      "Require passkeys",
      "Require a verified passkey for normal customer access. Preview checks enrollment and blocks changes that would lock customers out.",
    ],
  ] as const;
  const providers = page.navigation.find((link) => link.label === "Identity providers");
  return (
    <div className="grid gap-6">
      <p className="text-sm font-medium text-muted-foreground">
        Saved authentication methods — these values change only after Apply.
      </p>
      <div
        role="region"
        aria-label="Saved authentication methods"
        className="grid gap-6 lg:grid-cols-2"
      >
        <Panel
          title="Passwords"
          description="Email and password authentication for this identity directory."
        >
          <StatusBadge value={current.passwords_allowed === true ? "Allowed" : "Disabled"} />
          {current.passkey_required === true && (
            <p>
              Passkeys are required, so password sign-in is currently unavailable even when allowed.
            </p>
          )}
        </Panel>
        <Panel
          title="Passkeys"
          description="Customers unlock their authenticator with their device's screen lock. Auth360 does not receive biometric data."
        >
          <StatusBadge value={current.passkeys_allowed === true ? "Allowed" : "Disabled"} />
          <p>
            {current.passkey_required === true
              ? "Required for customer access."
              : "Optional when allowed."}
          </p>
          {current.passkeys_configured !== true && (
            <p role="status">
              The operator must configure the relying-party identity and hosted origins before
              passkeys can be enabled.
            </p>
          )}
        </Panel>
      </div>
      <Panel
        title="Directory authentication policy"
        description="Preview the effect before applying changes. Existing application requirements and access permissions still apply."
      >
        {action ? (
          <form
            ref={nativeForm}
            method="post"
            action={`${nativeBase}/passkey_policy_preview?identity_directory_id=${encodeURIComponent(page.directory!)}`}
            onSubmit={(event) => {
              event.preventDefault();
              void form.handleSubmit();
            }}
            className="grid gap-5"
          >
            <form.Subscribe selector={(state) => state.values}>
              {(values) => {
                const dirty =
                  values.allow_passwords !== String(current.passwords_allowed === true) ||
                  values.allow_passkeys !== String(current.passkeys_allowed === true) ||
                  values.require_passkey !== String(current.passkey_required === true);
                return (
                  <p role="status" className="rounded-lg border p-3">
                    {dirty ? (
                      <>
                        <strong>Unsaved changes.</strong> These selections are a draft. Preview does
                        not save them; only Apply changes updates the saved policy above.
                      </>
                    ) : (
                      "No unsaved changes. The selections match the saved policy."
                    )}
                  </p>
                );
              }}
            </form.Subscribe>
            <input type="hidden" name="_csrf" value={page.csrf} />
            <input
              type="hidden"
              name="expected_revision"
              value={typeof current.revision === "number" ? String(current.revision) : ""}
            />
            {fields.map(([name, title, description]) => (
              <form.Field key={name} name={name}>
                {(field) => (
                  <Field>
                    <FieldLabel htmlFor={`method-${name}`}>{title}</FieldLabel>
                    <FieldDescription id={`method-${name}-description`}>
                      {description}
                    </FieldDescription>
                    <select
                      className="console-input"
                      id={`method-${name}`}
                      name={name}
                      value={field.state.value}
                      onChange={(event) => field.handleChange(event.target.value)}
                      onBlur={field.handleBlur}
                      aria-describedby={`method-${name}-description`}
                    >
                      <option value="true">
                        {name === "require_passkey" ? "Required" : "Allowed"}
                      </option>
                      <option value="false">
                        {name === "require_passkey" ? "Not required" : "Disabled"}
                      </option>
                    </select>
                    <FieldError errors={field.state.meta.errors} />
                  </Field>
                )}
              </form.Field>
            ))}
            <p>
              Applying a change may sign customers out. The preview reports affected customers and
              blocks unsafe changes; no credentials are deleted.
            </p>
            <Button type="submit">Preview changes</Button>
          </form>
        ) : (
          <p>You can view this policy. Directory write permission is required to change it.</p>
        )}
      </Panel>
      <Panel
        title="External sign-in providers"
        description="Configure Google, Microsoft or another supported external sign-in provider separately. Provider availability and passkey requirements determine which options customers see."
      >
        {providers ? (
          <a className="console-button" href={providers.href}>
            Manage identity providers
          </a>
        ) : (
          <p>Provider configuration requires the corresponding directory permission.</p>
        )}
      </Panel>
    </div>
  );
}
