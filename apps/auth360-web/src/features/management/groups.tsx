import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { z } from "zod";
import { ConsoleShell } from "@/components/console-shell";
import { TextField, ChoiceField } from "@/components/form-fields";
import { FieldGroup } from "@/components/ui/field";
import { Button } from "@/components/ui/button";
import { CopyValue } from "@/components/copy-value";
import { SelectionForm } from "@/components/selection-form";
import { managementGroupInput } from "@/lib/management-schema";
import {
  getManagementGroups,
  getManagementGroup,
  createManagementGroup,
  updateManagementGroup,
  deleteManagementGroup,
  addManagementGroupMember,
  removeManagementGroupMember,
  revokeManagementGroupRole,
} from "@/server/management.functions";
import { ManagementRoleGrant } from "./role-grant";
type Group = Awaited<ReturnType<typeof getManagementGroup>>["group"];
function GroupForm({ tenantId, group }: { tenantId: string; group?: Group }) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: {
      name: group?.name ?? "",
      slug: group?.slug ?? "",
      description: group?.description ?? "",
      status: (group?.status ?? "active") as "active" | "disabled",
    },
    validators: {
      onChange: managementGroupInput.extend({ status: z.enum(["active", "disabled"]) }),
    },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = group
          ? await updateManagementGroup({
              data: {
                tenantId,
                groupId: group.id,
                input: { ...value, expected_revision: group.revision },
              },
            })
          : await createManagementGroup({ data: { tenantId, input: value } });
        setMessage(result.error ?? "Saved.");
        if (!result.error) {
          if (!group && result.result)
            window.location.assign(`/tenants/${tenantId}/groups/${result.result.id}`);
          else await router.invalidate();
        }
      } catch {
        setMessage("Unable to save this Group. Try again.");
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
        {(["name", "slug", "description"] as const).map((name) => (
          <form.Field key={name} name={name}>
            {(field) => (
              <TextField
                label={
                  name === "name"
                    ? "Group Name"
                    : name === "slug"
                      ? "Group Slug"
                      : "Group Description"
                }
                disabled={name === "slug" && Boolean(group)}
                value={field.state.value}
                onChange={(event) => field.handleChange(event.target.value)}
                onBlur={field.handleBlur}
                errors={field.state.meta.errors}
              />
            )}
          </form.Field>
        ))}
        {group && (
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
      {message && <p role="status">{message}</p>}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, pending]) => (
          <Button disabled={!canSubmit || pending} type="submit">
            {pending ? "Saving…" : group ? "Save Management Group" : "Create Management Group"}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
export function ManagementGroups({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementGroups>>;
}) {
  return <ManagementGroupsContent key={data.tenant.tenant_id} data={data} />;
}
function ManagementGroupsContent({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementGroups>>;
}) {
  const tenantId = data.tenant.tenant_id;
  return (
    <ConsoleShell data={data.console}>
      <a href={`/tenants/${tenantId}`}>Back to Tenant</a>
      <h1 className="text-3xl font-semibold">Management Groups</h1>
      <p>
        Tenant-scoped groups of global Management Users. These Groups grant no Realm application
        identity or Client access.
      </p>
      {data.groups.length === 0 ? (
        <p>No Management Groups yet.</p>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {data.groups.map((group) => (
            <a
              key={group.id}
              className="space-y-2 rounded-xl border bg-card p-6"
              href={`/tenants/${tenantId}/groups/${group.id}`}
            >
              <h2 className="text-xl font-semibold">{group.name}</h2>
              <p>
                {group.status} · {group.member_count} Members
              </p>
            </a>
          ))}
        </div>
      )}
      {data.permissions.includes("group:write") && (
        <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Create Management Group</h2>
          <GroupForm tenantId={tenantId} />
        </section>
      )}
    </ConsoleShell>
  );
}
export function ManagementGroupDetail({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementGroup>>;
}) {
  return (
    <ManagementGroupDetailContent key={`${data.tenant.tenant_id}:${data.group.id}`} data={data} />
  );
}
function ManagementGroupDetailContent({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementGroup>>;
}) {
  const router = useRouter();
  const tenantId = data.tenant.tenant_id;
  const canManage = data.permissions.includes("group:write");
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const action = async (perform: () => Promise<{ error: string | null }>) => {
    setPending(true);
    setMessage(null);
    try {
      const result = await perform();
      setMessage(result.error ?? "Updated.");
      if (!result.error) await router.invalidate();
    } catch {
      setMessage("Unable to update this Group. Try again.");
    } finally {
      setPending(false);
    }
  };
  return (
    <ConsoleShell data={data.console}>
      <a href={`/tenants/${tenantId}/groups`}>Back to Management Groups</a>
      <h1 className="text-3xl font-semibold">{data.group.name}</h1>
      <CopyValue value={data.group.id} label="Management Group ID" />
      <p>Status: {data.group.status}</p>
      {canManage && (
        <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Group Settings</h2>
          <GroupForm key={data.group.revision} tenantId={tenantId} group={data.group} />
        </section>
      )}
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Management User Membership</h2>
        {data.members.length === 0 ? (
          <p>No members yet.</p>
        ) : (
          data.members.map((member) => (
            <div
              key={member.mapping_id}
              className="flex flex-wrap items-center justify-between gap-3"
            >
              <p>
                <a href={`/tenants/${tenantId}/users/${member.user_id}`}>{member.display_name}</a> ·{" "}
                {member.membership_role} ·{" "}
                {member.tenant_mapping_active
                  ? "Active Tenant membership"
                  : "Inactive Tenant membership; confers no authority"}
              </p>
              {canManage && (
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() =>
                    void action(() =>
                      removeManagementGroupMember({
                        data: { tenantId, groupId: data.group.id, userId: member.user_id },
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
        {canManage && (
          <SelectionForm
            label="Management User"
            options={data.users
              .filter(
                (user) =>
                  user.status === "active" &&
                  !data.members.some((member) => member.user_id === user.user_id),
              )
              .map((user) => [user.user_id, user.display_name])}
            submitLabel="Add Management Member"
            onSubmit={async (userId) => {
              const result = await addManagementGroupMember({
                data: { tenantId, groupId: data.group.id, input: { user_id: userId } },
              });
              if (!result.error) await router.invalidate();
              return result;
            }}
          />
        )}
      </section>
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Management Role Grants</h2>
        {!data.permissions.includes("role:read") ? (
          <p>You do not have permission to view role grants.</p>
        ) : data.roles.length === 0 ? (
          <p>No Group role grants.</p>
        ) : (
          data.roles.map((role) => (
            <div
              key={role.mapping_id}
              className="flex flex-wrap items-center justify-between gap-3"
            >
              <p>
                {role.role_code} · Resource Set {role.resource_set_id}.{" "}
                {data.group.status === "active"
                  ? "Inherited by active Tenant members of this Group."
                  : "Inert while this Group is disabled."}
              </p>
              {canManage && (
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() =>
                    void action(() =>
                      revokeManagementGroupRole({ data: { tenantId, mappingId: role.mapping_id } }),
                    )
                  }
                >
                  Revoke {role.role_code} Group Grant
                </Button>
              )}
            </div>
          ))
        )}
      </section>
      {canManage && (
        <ManagementRoleGrant
          key={data.group.id}
          tenantId={tenantId}
          subjectId={data.group.id}
          group
          onGranted={() => router.invalidate()}
        />
      )}
      {message && <p role="status">{message}</p>}
      {canManage && (
        <Button
          variant="destructive"
          disabled={pending}
          onClick={() => {
            if (
              !window.confirm(
                `Delete ${data.group.name}? Remove memberships and role grants first.`,
              )
            )
              return;
            void action(async () => {
              const result = await deleteManagementGroup({
                data: { tenantId, groupId: data.group.id },
              });
              if (!result.error) window.location.assign(`/tenants/${tenantId}/groups`);
              return result;
            });
          }}
        >
          Delete Management Group
        </Button>
      )}
    </ConsoleShell>
  );
}
