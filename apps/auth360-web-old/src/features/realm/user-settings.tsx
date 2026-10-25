import { toast } from "sonner";
import { UnsavedChanges } from "@/components/unsaved-changes";
import { FormFailure } from "@auth360/identity-core-ui/components/form-failure";
import { realmHref } from "@/lib/client-schema";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { Link, useRouter } from "@tanstack/react-router";
import { TextField, ChoiceField } from "@auth360/identity-core-ui/components/form-fields";
import { FieldGroup } from "@auth360/identity-core-ui/components/field";
import { Button } from "@auth360/identity-core-ui/components/button";
import type { ClientScope } from "@/lib/client-schema";
import { realmUserSettings, realmIdentifierInput } from "@/lib/resource-schema";
import { updateRealmUser, addRealmIdentifier } from "@/server/realm-user.functions";

export function UserSettings({
  scope,
  user,
}: {
  scope: ClientScope;
  user: { id: string; display_name: string; status: string; revision: number };
}) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const [expectedRevision] = useState(user.revision);
  const [conflict, setConflict] = useState(false);
  const form = useForm({
    defaultValues: {
      display_name: user.display_name,
      status: "unchanged" as "unchanged" | "active" | "disabled",
    },
    validators: { onChange: realmUserSettings },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await updateRealmUser({
          data: { scope, userId: user.id, revision: expectedRevision, input: value },
        });
        setMessage(result.error);
        setConflict("conflict" in result && result.conflict === true);
        if (!result.error) {
          toast.success("Changes saved.");
          form.reset(value);
          await router.invalidate();
          await router.navigate({ to: String(`${realmHref(scope)}/users/${user.id}`) });
        }
      } catch {
        setMessage("Unable to save. Try again.");
      }
    },
  });
  return (
    <>
      <UnsavedChanges isDirty={() => form.store.state.isDirty} />
      <form
        className="space-y-5"
        onSubmit={(event) => {
          event.preventDefault();
          void form.handleSubmit();
        }}
      >
        <FieldGroup>
          <form.Field name="display_name">
            {(field) => (
              <TextField
                label="Display Name"
                value={field.state.value}
                onChange={(event) => field.handleChange(event.target.value)}
                onBlur={field.handleBlur}
                errors={field.state.meta.errors}
              />
            )}
          </form.Field>
          <form.Field name="status">
            {(field) => (
              <ChoiceField
                label="User Status"
                value={field.state.value}
                onChange={(value) =>
                  field.handleChange(value as "unchanged" | "active" | "disabled")
                }
                options={[
                  ["unchanged", `Keep current (${user.status})`],
                  ["active", "Active"],
                  ["disabled", "Disabled"],
                ]}
                errors={field.state.meta.errors}
              />
            )}
          </form.Field>
        </FieldGroup>
        <p className="text-sm text-muted-foreground">
          Disabling this Realm User ends their Realm sessions. Re-enabling does not restore old
          sessions.
        </p>
        <FormFailure
          message={message}
          conflict={conflict}
          onReload={() => {
            form.reset();
            window.location.reload();
          }}
        />
        <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
          {([canSubmit, pending]) => (
            <Button disabled={!canSubmit || pending} type="submit">
              {pending ? "Saving…" : "Save Realm User"}
            </Button>
          )}
        </form.Subscribe>
        <Button asChild variant="outline">
          <Link to={String(`${realmHref(scope)}/users/${user.id}`)}>Cancel</Link>
        </Button>
      </form>
    </>
  );
}
export function IdentifierForm({ scope, userId }: { scope: ClientScope; userId: string }) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: { kind: "email" as "email" | "username", value: "" },
    validators: { onChange: realmIdentifierInput },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await addRealmIdentifier({ data: { scope, userId, input: value } });
        setMessage(result.error ?? "Identifier added.");
        if (!result.error) {
          form.reset();
          await router.invalidate();
        }
      } catch {
        setMessage("Unable to add this identifier. Try again.");
      }
    },
  });
  return (
    <form
      className="space-y-5"
      onSubmit={(event) => {
        event.preventDefault();
        void form.handleSubmit();
      }}
    >
      <FieldGroup>
        <form.Field name="kind">
          {(field) => (
            <ChoiceField
              label="Identifier Type"
              value={field.state.value}
              onChange={(value) => field.handleChange(value as "email" | "username")}
              options={[
                ["email", "Email"],
                ["username", "Username"],
              ]}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
        <form.Field name="value">
          {(field) => (
            <TextField
              label="Identifier Value"
              value={field.state.value}
              onChange={(event) => field.handleChange(event.target.value)}
              onBlur={field.handleBlur}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
      </FieldGroup>
      {message && <p role="status">{message}</p>}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, pending]) => (
          <Button variant="outline" disabled={!canSubmit || pending} type="submit">
            {pending ? "Adding…" : "Add Identifier"}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
