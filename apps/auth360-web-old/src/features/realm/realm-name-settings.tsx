import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { realmInput } from "@/lib/realm-schema";
import { realmHref } from "@/lib/client-schema";
import { renameRealm, type getRealm } from "@/server/realm.functions";
import { TextField } from "@auth360/identity-core-ui/components/form-fields";
import { Button } from "@auth360/identity-core-ui/components/button";
import { UnsavedChanges } from "@/components/unsaved-changes";
export function RealmNameSettings({ data }: { data: Awaited<ReturnType<typeof getRealm>> }) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: { name: data.summary.realm.name },
    validators: { onChange: realmInput.pick({ name: true }) },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await renameRealm({
          data: {
            tenantId: data.tenantId,
            realmId: data.summary.realm.id,
            revision: data.summary.realm.revision,
            name: value.name,
          },
        });
        setMessage(result.error ?? "Realm details saved.");
        if (!result.error) {
          form.reset(value);
          await router.invalidate();
        }
      } catch {
        setMessage("Unable to update Realm details. Try again.");
      }
    },
  });
  return (
    <section className="max-w-2xl space-y-4 rounded-xl border bg-card p-6">
      <h2 className="text-xl font-semibold">Realm details</h2>
      <p className="text-sm text-muted-foreground">
        Change the display name. The Realm ID, slug and issuer stay fixed so existing application
        connections keep working.
      </p>
      <UnsavedChanges isDirty={() => form.store.state.isDirty} />
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          void form.handleSubmit();
        }}
      >
        <form.Field name="name">
          {(field) => (
            <TextField
              label="Realm name"
              value={field.state.value}
              onChange={(e) => field.handleChange(e.target.value)}
              onBlur={field.handleBlur}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
        <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
          {([canSubmit, pending]) => (
            <Button type="submit" disabled={!canSubmit || pending}>
              {pending ? "Saving…" : "Save Realm details"}
            </Button>
          )}
        </form.Subscribe>
        <Button asChild variant="ghost">
          <a href={realmHref({ tenantId: data.tenantId, realmId: data.summary.realm.id })}>
            Back to overview
          </a>
        </Button>
        {message && <p role="status">{message}</p>}
      </form>
    </section>
  );
}
