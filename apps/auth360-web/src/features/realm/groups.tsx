import { z } from "zod";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { ConsoleShell } from "@/components/console-shell";
import { TextField, ChoiceField } from "@/components/form-fields";
import { FieldGroup, FieldSet } from "@/components/ui/field";
import { Button } from "@/components/ui/button";
import { SelectionForm } from "@/components/selection-form";
import { CopyValue } from "@/components/copy-value";
import { realmHref } from "@/lib/client-schema";
import { groupInput, groupSettings } from "@/lib/group-schema";
import {
  getGroups,
  getGroup,
  createGroup,
  updateGroup,
  deleteGroup,
  setGroupMember,
} from "@/server/group.functions";

function GroupForm({
  initial,
  onSubmit,
}: {
  initial?: { name: string; description?: string | null; status: string };
  onSubmit: (value: {
    name: string;
    slug: string;
    description: string;
    status: "active" | "disabled";
  }) => Promise<{ error: string | null }>;
}) {
  const [message, setMessage] = useState<string | null>(null);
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
        setMessage(result.error ?? "Saved.");
      } catch {
        setMessage("Unable to save. Try again.");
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
      {message && <p role="status">{message}</p>}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, pending]) => (
          <Button type="submit" disabled={!canSubmit || pending}>
            {pending ? "Saving…" : initial ? "Save Group" : "Create Group"}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
export function Groups({ data }: { data: Awaited<ReturnType<typeof getGroups>> }) {
  return (
    <GroupsContent key={`${data.tenantId ?? "standalone"}:${data.summary.realm.id}`} data={data} />
  );
}
function GroupsContent({ data }: { data: Awaited<ReturnType<typeof getGroups>> }) {
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const base = realmHref(scope);
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">Realm Groups</h1>
      <p>
        Realm Groups grant application access within this Realm. They carry no management authority.
      </p>
      {data.groups.length === 0 ? (
        <p>No Realm Groups yet.</p>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {data.groups.map((group) => (
            <a
              className="rounded-xl border bg-card p-6"
              href={`${base}/groups/${group.id}`}
              key={group.id}
            >
              <h2 className="text-xl font-semibold">{group.name}</h2>
              <p>
                {group.status} · {group.member_count} Members
              </p>
            </a>
          ))}
        </div>
      )}
      <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Create Realm Group</h2>
        <GroupForm
          onSubmit={async (input) => {
            const result = await createGroup({ data: { scope, input } });
            if (result.id) window.location.assign(`${base}/groups/${result.id}`);
            return result;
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
      <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Group Settings</h2>
        <p className="text-sm text-muted-foreground">Revision: {data.group.revision}</p>
        <GroupForm
          key={data.group.revision}
          initial={data.group}
          onSubmit={async (input) => {
            const result = await updateGroup({
              data: { scope, groupId: data.group.id, revision: data.group.revision, input },
            });
            if (!result.error) await router.invalidate();
            return result;
          }}
        />
      </section>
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
            </div>
          ))
        )}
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
            if (!result.error) await router.invalidate();
            return result;
          }}
        />
      </section>
      {error && <p role="alert">{error}</p>}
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
    </ConsoleShell>
  );
}
