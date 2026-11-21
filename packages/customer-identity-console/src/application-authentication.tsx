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
        title="Application authentication"
        description="A passkey requirement applies to sign-in for this application, independently of the directory's optional methods."
      >
        {policy.state === "unavailable" ? (
          <p role="alert">
            The current application requirement could not be loaded. Reload before making changes.
          </p>
        ) : (
          <>
            <StatusBadge
              value={policy.required ? "Passkey required" : "Other permitted methods accepted"}
            />
            {!policy.directoryAllows && (
              <p>
                Directory passkeys are disabled. Enable them in Authentication methods before
                requiring them here.
              </p>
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
                        ? "Unsaved changes. Preview does not save this requirement; only Apply changes commits it."
                        : "The selection matches the saved application requirement."}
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
                        Require passkeys for this application
                      </FieldLabel>
                      <FieldDescription id="application-passkey-description">
                        Turn this off to accept other directory-permitted methods. Changes use a
                        safety preview and current application revision.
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
                        <option value="true">Required</option>
                        <option value="false">Not required</option>
                      </select>
                      <FieldError errors={field.state.meta.errors} />
                    </Field>
                  )}
                </form.Field>
                <Button type="submit">Preview application policy</Button>
              </form>
            ) : (
              <p className="mt-4">
                Application write permission is required to change this requirement.
              </p>
            )}
          </>
        )}
      </Panel>
    </section>
  );
}
