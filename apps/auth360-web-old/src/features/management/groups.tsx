import { toast } from "sonner";
import { UnsavedChanges } from "@/components/unsaved-changes";
import { FormFailure } from "@auth360/identity-core-ui/components/form-failure";
import { ResourceDirectory } from "@/components/resource-directory";
import { DetailActionDialog } from "@auth360/identity-core-ui/components/detail-action-dialog";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { Link, useRouter } from "@tanstack/react-router";
import { z } from "zod";
import { ConsoleShell } from "@/components/console-shell";
import { TextField, ChoiceField } from "@auth360/identity-core-ui/components/form-fields";
import { FieldGroup } from "@auth360/identity-core-ui/components/field";
import { Button } from "@auth360/identity-core-ui/components/button";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { SelectionForm } from "@auth360/identity-core-ui/components/selection-form";
import { managementGroupInput } from "@/lib/management-schema";
import {
  getManagementGroupDirectory,
  getManagementCreateContext,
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
  const [expectedRevision] = useState(group?.revision);
  const [conflict, setConflict] = useState(false);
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
                input: { ...value, expected_revision: expectedRevision! },
              },
            })
          : await createManagementGroup({ data: { tenantId, input: value } });
        setConflict("conflict" in result && result.conflict === true);
        setMessage(result.error);
        if (!result.error) {
          toast.success("Changes saved.");
          form.reset(value);
          await router.invalidate();
          await router.navigate({
            to: String(`/tenants/${tenantId}/groups/${group?.id ?? result.result!.id}`),
          });
        }
      } catch {
        setMessage("Unable to save this Group. Try again.");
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
              {pending ? "Saving…" : group ? "Save Management Group" : "Create Management Group"}
            </Button>
          )}
        </form.Subscribe>
        <Button asChild variant="outline">
          <Link to={String(`/tenants/${tenantId}/groups${group ? `/${group.id}` : ""}`)}>
            Cancel
          </Link>
        </Button>
      </form>
    </>
  );
}
export function ManagementGroups({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementGroupDirectory>>;
}) {
  const base = `/tenants/${data.tenant.tenant_id}/groups`;
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={`${base}:${JSON.stringify(data.query)}`}
        title="Management Groups"
        base={base}
        query={data.query}
        items={data.directory.items}
        nextCursor={data.directory.next_cursor}
        canCreate={data.permissions.includes("group:write")}
        createLabel="Create Management Group"
        columns={[
          { label: "Description", cell: (group) => group.description || "—" },
          { label: "Status", cell: (group) => group.status },
          { label: "Members", cell: (group) => group.member_count },
        ]}
      />
    </ConsoleShell>
  );
}
export function ManagementGroupEditor({
  data,
}: {
  data:
    | Awaited<ReturnType<typeof getManagementCreateContext>>
    | Awaited<ReturnType<typeof getManagementGroup>>;
}) {
  const group = "group" in data ? data.group : undefined;
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">
        {group ? `Edit ${group.name}` : "Create Management Group"}
      </h1>
      <section className="max-w-2xl rounded-xl border bg-card p-6">
        <GroupForm
          key={`${data.tenant.tenant_id}:${group?.id ?? "new"}`}
          tenantId={data.tenant.tenant_id}
          group={group}
        />
      </section>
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
      <p>{data.group.description}</p>
      {canManage && (
        <Button asChild variant="outline">
          <Link to={String(`/tenants/${tenantId}/groups/${data.group.id}/edit`)}>
            Edit Management Group
          </Link>
        </Button>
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
          <DetailActionDialog
            action="Add Management Member"
            title="Add Management Member"
            description={`Add an existing Tenant member to ${data.group.name}.`}
          >
            {(close) => (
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
        <DetailActionDialog
          action="Grant Management Role"
          title="Grant Management Role"
          description={`Grant a scoped management role to ${data.group.name}.`}
        >
          {(close) => (
            <ManagementRoleGrant
              key={data.group.id}
              tenantId={tenantId}
              subjectId={data.group.id}
              group
              onGranted={async () => {
                await router.invalidate();
                close();
              }}
            />
          )}
        </DetailActionDialog>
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
