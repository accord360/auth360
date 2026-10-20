import { toast } from "sonner";
import { UnsavedChanges } from "@/components/unsaved-changes";
import { FormFailure } from "@/components/form-failure";
import { ResourceDirectory } from "@/components/resource-directory";
import { DetailActionDialog } from "@/components/detail-action-dialog";
import { getRealmFeatureContext } from "@/server/realm-console.functions";
import { z } from "zod";
import { useRef, useState } from "react";
import { useForm } from "@tanstack/react-form";
import { Link, useRouter } from "@tanstack/react-router";
import { ConsoleShell } from "@/components/console-shell";
import { TextField, ChoiceField } from "@/components/form-fields";
import { FieldGroup, FieldSet } from "@/components/ui/field";
import { Button } from "@/components/ui/button";
import { SelectionForm } from "@/components/selection-form";
import { CopyValue } from "@/components/copy-value";
import { realmHref } from "@/lib/client-schema";
import { groupInput, groupSettings } from "@/lib/group-schema";
import {
  getGroupDirectory,
  getGroup,
  createGroup,
  updateGroup,
  deleteGroup,
  setGroupMember,
} from "@/server/group.functions";

function GroupForm({
  initial,
  onSubmit,
  cancelHref,
  onSuccess,
}: {
  cancelHref: string;
  onSuccess: () => Promise<void>;
  initial?: { name: string; description?: string | null; status: string };
  onSubmit: (value: {
    name: string;
    slug: string;
    description: string;
    status: "active" | "disabled";
  }) => Promise<{ error: string | null; conflict?: boolean }>;
}) {
  const [message, setMessage] = useState<string | null>(null);
  const [conflict, setConflict] = useState(false);
  const form = useForm({
    defaultValues: {
      name: initial?.name ?? "",
      slug: "",
      description: initial?.description ?? "",
      status: (initial?.status ?? "active") as "active" | "disabled",
    },
    validators: {
      onChange: groupSettings.extend({ slug: initial ? z.string() : groupInput.shape.slug }),
    },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await onSubmit(value);
        setMessage(result.error);
        setConflict(result.conflict ?? false);
        if (!result.error) {
          toast.success("Changes saved.");
          form.reset(value);
          await onSuccess();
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
        <form.Subscribe selector={(state) => state.isSubmitting}>
          {(pending) => (
            <FieldSet disabled={pending}>
              <FieldGroup>
                {(["name", ...(!initial ? ["slug" as const] : []), "description"] as const).map(
                  (name) => (
                    <form.Field name={name} key={name}>
                      {(field) => (
                        <TextField
                          label={
                            name === "name"
                              ? "Group Name"
                              : name === "slug"
                                ? "Group Slug"
                                : "Description"
                          }
                          value={field.state.value}
                          onChange={(event) => field.handleChange(event.target.value)}
                          onBlur={field.handleBlur}
                          errors={field.state.meta.errors}
                        />
                      )}
                    </form.Field>
                  ),
                )}
                {initial && (
                  <form.Field name="status">
                    {(field) => (
                      <ChoiceField
                        label="Group Status"
                        value={field.state.value}
                        onChange={(value) => field.handleChange(value as "active" | "disabled")}
                        options={[
                          ["active", "Active"],
                          ["disabled", "Disabled"],
                        ]}
                        errors={field.state.meta.errors}
                      />
                    )}
                  </form.Field>
                )}
              </FieldGroup>
            </FieldSet>
          )}
        </form.Subscribe>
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
            <Button type="submit" disabled={!canSubmit || pending}>
              {pending ? "Saving…" : initial ? "Save Group" : "Create Group"}
            </Button>
          )}
        </form.Subscribe>
        <Button asChild variant="outline">
          <Link to={cancelHref}>Cancel</Link>
        </Button>
      </form>
    </>
  );
}
export function Groups({ data }: { data: Awaited<ReturnType<typeof getGroupDirectory>> }) {
  const base = `${realmHref({ tenantId: data.tenantId, realmId: data.summary.realm.id })}/groups`;
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={`${base}:${JSON.stringify(data.query)}`}
        title="Realm Groups"
        base={base}
        query={data.query}
        items={data.directory.items}
        nextCursor={data.directory.next_cursor}
        canCreate={data.canManage}
        createLabel="Create Realm Group"
        columns={[
          { label: "Status", cell: (group) => group.status },
          { label: "Members", cell: (group) => group.member_count },
        ]}
      />
    </ConsoleShell>
  );
}
export function GroupEditor({
  data,
}: {
  data: Awaited<ReturnType<typeof getRealmFeatureContext>> | Awaited<ReturnType<typeof getGroup>>;
}) {
  return (
    <GroupEditorContent
      key={`${data.summary.realm.id}:${"group" in data ? data.group.id : "new"}`}
      data={data}
    />
  );
}
function GroupEditorContent({
  data,
}: {
  data: Awaited<ReturnType<typeof getRealmFeatureContext>> | Awaited<ReturnType<typeof getGroup>>;
}) {
  const router = useRouter();
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const group = "group" in data ? data.group : undefined;
  const [revision] = useState(group?.revision);
  const savedId = useRef(group?.id);
  const base = `${realmHref(scope)}/groups`;
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">
        {group ? `Edit ${group.name}` : "Create Realm Group"}
      </h1>
      <section className="max-w-2xl rounded-xl border bg-card p-6">
        <GroupForm
          key={`${base}:${group?.id ?? "new"}`}
          initial={group}
          cancelHref={group ? `${base}/${group.id}` : base}
          onSubmit={async (input) => {
            if (group)
              return updateGroup({
                data: { scope, groupId: group.id, revision: revision!, input },
              });
            const result = await createGroup({ data: { scope, input } });
            if (result.id) savedId.current = result.id;
            return result;
          }}
          onSuccess={async () => {
            await router.invalidate();
            if (savedId.current)
              await router.navigate({ to: String(`${base}/${savedId.current}`) });
          }}
        />
      </section>
    </ConsoleShell>
  );
}
export function GroupDetail({ data }: { data: Awaited<ReturnType<typeof getGroup>> }) {
  return <GroupDetailContent key={`${data.summary.realm.id}:${data.group.id}`} data={data} />;
}
function GroupDetailContent({ data }: { data: Awaited<ReturnType<typeof getGroup>> }) {
  const router = useRouter();
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const action = async (perform: () => Promise<{ error: string | null }>) => {
    setPending(true);
    setError(null);
    try {
      const result = await perform();
      setError(result.error);
      if (!result.error) await router.invalidate();
    } catch {
      setError("Unable to complete this action. Try again.");
    } finally {
      setPending(false);
    }
  };
  return (
    <ConsoleShell data={data.console}>
      <a href={`${realmHref(scope)}/groups`}>Back to Realm Groups</a>
      <h1 className="text-3xl font-semibold">{data.group.name}</h1>
      <CopyValue value={data.group.id} label="Realm Group Identifier" />
      <p>{data.group.description}</p>
      <p>Status: {data.group.status}</p>
      <p className="text-sm text-muted-foreground">Revision: {data.group.revision}</p>
      {data.canManage && (
        <Button asChild variant="outline">
          <Link to={String(`${realmHref(scope)}/groups/${data.group.id}/edit`)}>
            Edit Realm Group
          </Link>
        </Button>
      )}
      <section className="space-y-5 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Members</h2>
        {data.members.length === 0 ? (
          <p>No members yet.</p>
        ) : (
          data.members.map((member) => (
            <div
              className="flex flex-wrap items-center justify-between gap-3"
              key={member.mapping_id}
            >
              <a href={`${realmHref(scope)}/users/${member.realm_user_id}`}>
                {member.display_name} · {member.status}
              </a>
              {data.canManage && (
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() =>
                    void action(() =>
                      setGroupMember({
                        data: {
                          scope,
                          groupId: data.group.id,
                          userId: member.realm_user_id,
                          add: false,
                        },
                      }),
                    )
                  }
                >
                  Remove {member.display_name}
                </Button>
              )}
            </div>
          ))
        )}
        {data.canManage && (
          <DetailActionDialog
            action="Add Member"
            title="Add Member"
            description={`Add a Realm User to ${data.group.name}.`}
          >
            {(close) => (
              <SelectionForm
                label="Realm User"
                options={data.users
                  .filter(
                    (user) =>
                      user.status === "active" &&
                      !data.members.some((member) => member.realm_user_id === user.id),
                  )
                  .map((user) => [user.id, user.display_name] as const)}
                submitLabel="Add Member"
                onSubmit={async (userId) => {
                  const result = await setGroupMember({
                    data: { scope, groupId: data.group.id, userId, add: true },
                  });
                  if (!result.error) {
                    await router.invalidate();
                    close();
                  }
                  return result;
                }}
              />
            )}
          </DetailActionDialog>
        )}
      </section>
      {error && <p role="alert">{error}</p>}
      {data.canManage && (
        <Button
          variant="destructive"
          disabled={pending}
          onClick={() => {
            if (!window.confirm(`Delete ${data.group.name}? Remove memberships and grants first.`))
              return;
            void action(async () => {
              const result = await deleteGroup({ data: { scope, groupId: data.group.id } });
              if (!result.error) window.location.assign(`${realmHref(scope)}/groups`);
              return result;
            });
          }}
        >
          Delete Group
        </Button>
      )}
    </ConsoleShell>
  );
}
