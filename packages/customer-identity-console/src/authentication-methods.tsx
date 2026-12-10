import { validationErrors, msg } from "@auth360/ui-localization";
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
    ["allow_passwords", msg("allowPasswords"), msg("customersCanCreateAccountsAndSignInWith")],
    ["allow_passkeys", msg("allowPasskeys"), msg("offerPasskeySignupAndSignInAllowingPasskeys")],
    [
      "require_passkey",
      msg("requirePasskeys"),
      msg("requireVerifiedPasskeyForNormalCustomerAccessPreview"),
    ],
  ] as const;
  const providers = page.navigation.find((link) => link.label === "Identity providers");
  return (
    <div className="grid gap-6">
      <p className="text-sm font-medium text-muted-foreground">
        {msg("savedAuthenticationMethodsTheseValuesChangeOnlyAfter")}
      </p>
      <div
        role="region"
        aria-label={msg("savedAuthenticationMethods")}
        className="grid gap-6 lg:grid-cols-2"
      >
        <Panel
          title={msg("passwords")}
          description={msg("emailAndPasswordAuthenticationForIdentityDirectory")}
        >
          <StatusBadge value={current.passwords_allowed === true ? "Allowed" : "Disabled"} />
          {current.passkey_required === true && (
            <p>{msg("passkeysAreRequiredSoPasswordSignInIs")}</p>
          )}
        </Panel>
        <Panel
          title={msg("passkeys")}
          description={msg("customersUnlockTheirAuthenticatorWithTheirDeviceScreen")}
        >
          <StatusBadge value={current.passkeys_allowed === true ? "Allowed" : "Disabled"} />
          <p>
            {current.passkey_required === true
              ? msg("requiredForCustomerAccess")
              : msg("optionalWhenAllowed")}
          </p>
          {current.passkeys_configured !== true && (
            <p role="status">{msg("operatorMustConfigureRelyingPartyIdentityAndHosted")}</p>
          )}
        </Panel>
      </div>
      <Panel
        title={msg("directoryAuthenticationPolicy")}
        description={msg("previewEffectBeforeApplyingChangesExistingApplicationRequirements")}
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
                        <strong>{msg("unsavedChanges")}</strong>
                        {msg("theseSelectionsAreDraftPreviewDoesNotSave")}
                      </>
                    ) : (
                      msg("noUnsavedChangesSelectionsMatchSavedPolicy")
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
                        {name === "require_passkey" ? msg("required") : msg("allowed")}
                      </option>
                      <option value="false">
                        {name === "require_passkey" ? msg("notRequired") : msg("disabled")}
                      </option>
                    </select>
                    <FieldError errors={validationErrors(field.state.meta.errors)} />
                  </Field>
                )}
              </form.Field>
            ))}
            <p>{msg("applyingChangeMaySignCustomersOutPreviewReports")}</p>
            <Button type="submit">{msg("previewChanges")}</Button>
          </form>
        ) : (
          <p>{msg("youCanViewPolicyDirectoryWritePermissionIs")}</p>
        )}
      </Panel>
      <Panel
        title={msg("externalSignInProviders")}
        description={msg("configureGoogleMicrosoftOrAnotherSupportedExternalSign")}
      >
        {providers ? (
          <a className="console-button" href={providers.href}>
            {msg("manageIdentityProviders")}
          </a>
        ) : (
          <p>{msg("providerConfigurationRequiresCorrespondingDirectoryPermission")}</p>
        )}
      </Panel>
    </div>
  );
}
