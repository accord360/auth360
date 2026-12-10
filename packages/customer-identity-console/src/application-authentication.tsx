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
export function ApplicationAuthentication({
  page,
  nativeBase,
}: {
  page: Page;
  nativeBase: string;
}) {
  const policy = page.applicationAuthentication;
  const nativeForm = useRef<HTMLFormElement>(null);
  const form = useForm({
    defaultValues: { require_passkey: policy?.required ? "true" : "false" },
    validators: { onSubmit: z.object({ require_passkey: z.enum(["true", "false"]) }) },
    onSubmit: () => {
      nativeForm.current?.submit();
    },
  });
  if (!policy) return null;
  const client = record(page.data).id;
  return (
    <section id="authentication" className="scroll-mt-6">
      <Panel
        title={msg("applicationAuthentication")}
        description={msg("passkeyRequirementAppliesToSignInForApplication")}
      >
        {policy.state === "unavailable" ? (
          <p role="alert">{msg("currentApplicationRequirementCouldNotBeLoadedReload")}</p>
        ) : (
          <>
            <StatusBadge
              value={policy.required ? "Passkey required" : "Other permitted methods accepted"}
            />
            {!policy.directoryAllows && (
              <p>{msg("directoryPasskeysAreDisabledEnableThemInAuthentication")}</p>
            )}
            {policy.canEdit && typeof client === "string" ? (
              <form
                method="post"
                ref={nativeForm}
                action={`${nativeBase}/passkey_policy_preview?identity_directory_id=${page.directory}&client_id=${client}`}
                onSubmit={(event) => {
                  event.preventDefault();
                  void form.handleSubmit();
                }}
                className="mt-5 grid gap-4"
              >
                <form.Subscribe selector={(state) => state.values.require_passkey}>
                  {(value) => (
                    <p role="status">
                      {value !== String(policy.required === true)
                        ? msg("unsavedChangesPreviewDoesNotSaveRequirementOnly")
                        : msg("selectionMatchesSavedApplicationRequirement")}
                    </p>
                  )}
                </form.Subscribe>
                <input type="hidden" name="_csrf" value={page.csrf} />
                <input type="hidden" name="client_id" value={client} />
                <input type="hidden" name="expected_revision" value={policy.revision} />
                <form.Field name="require_passkey">
                  {(field) => (
                    <Field>
                      <FieldLabel htmlFor="application-require-passkey">
                        {msg("requirePasskeysForApplication")}
                      </FieldLabel>
                      <FieldDescription id="application-passkey-description">
                        {msg("turnOffToAcceptOtherDirectoryPermittedMethods")}
                      </FieldDescription>
                      <select
                        id="application-require-passkey"
                        name={field.name}
                        value={field.state.value}
                        onChange={(event) => field.handleChange(event.target.value)}
                        onBlur={field.handleBlur}
                        aria-describedby="application-passkey-description"
                        className="console-input"
                      >
                        <option value="true">{msg("required")}</option>
                        <option value="false">{msg("notRequired")}</option>
                      </select>
                      <FieldError errors={validationErrors(field.state.meta.errors)} />
                    </Field>
                  )}
                </form.Field>
                <Button type="submit">{msg("previewApplicationPolicy")}</Button>
              </form>
            ) : (
              <p className="mt-4">
                {msg("applicationWritePermissionIsRequiredToChangeRequirement")}
              </p>
            )}
          </>
        )}
      </Panel>
    </section>
  );
}
