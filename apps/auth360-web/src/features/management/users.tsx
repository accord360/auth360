import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { ConsoleShell } from "@/components/console-shell";
import { TextField, ChoiceField } from "@/components/form-fields";
import { FieldGroup } from "@/components/ui/field";
import { Button } from "@/components/ui/button";
import { CopyValue } from "@/components/copy-value";
import { invitationInput } from "@/lib/management-schema";
import {
  getManagementUsers,
  getManagementUser,
  inviteManagementUser,
  revokeManagementUser,
  resendManagementInvitation,
  revokeManagementInvitation,
  revokeManagementUserRole,
} from "@/server/management.functions";
import { ManagementRoleGrant } from "./role-grant";
function InvitationForm({
  tenantId,
  onInvited,
}: {
  tenantId: string;
  onInvited: () => Promise<void>;
}) {
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: { email: "", display_name: "", membership_role: "member" as "member" | "owner" },
    validators: { onChange: invitationInput },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = await inviteManagementUser({ data: { tenantId, input: value } });
        setMessage(
          result.error ??
            (result.result?.status === "activated"
              ? "Tenant membership granted to the existing verified Management User."
              : "Invitation created. The recipient joins after verifying their invited email address."),
        );
        if (!result.error) {
          form.reset();
          await onInvited();
        }
      } catch {
        setMessage("Unable to invite this User. Try again.");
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
        {(["email", "display_name"] as const).map((name) => (
          <form.Field key={name} name={name}>
            {(field) => (
              <TextField
                label={name === "email" ? "Invitation Email" : "Display Name (Optional)"}
                type={name === "email" ? "email" : "text"}
                value={field.state.value}
                onChange={(event) => field.handleChange(event.target.value)}
                onBlur={field.handleBlur}
                errors={field.state.meta.errors}
              />
            )}
          </form.Field>
        ))}
        <form.Field name="membership_role">
          {(field) => (
            <ChoiceField
              label="Tenant Membership Role"
              value={field.state.value}
              onChange={(value) => field.handleChange(value as "member" | "owner")}
              options={[
                ["member", "Member"],
                ["owner", "Owner"],
              ]}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
      </FieldGroup>
      {message && <p role="status">{message}</p>}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, pending]) => (
          <Button disabled={!canSubmit || pending} type="submit">
            {pending ? "Inviting…" : "Invite Management User"}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
export function ManagementUsers({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementUsers>>;
}) {
  return <ManagementUsersContent key={data.tenant.tenant_id} data={data} />;
}
function ManagementUsersContent({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementUsers>>;
}) {
  const router = useRouter();
  const tenantId = data.tenant.tenant_id;
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const canManage = data.permissions.includes("user:write");
  const action = async (perform: () => Promise<{ error: string | null }>) => {
    setPending(true);
    setMessage(null);
    try {
      const result = await perform();
      setMessage(result.error ?? "Invitation updated.");
      if (!result.error) await router.invalidate();
    } catch {
      setMessage("Unable to update this invitation. Try again.");
    } finally {
      setPending(false);
    }
  };
  return (
    <ConsoleShell data={data.console}>
      <a href={`/tenants/${tenantId}`}>Back to Tenant</a>
      <h1 className="text-3xl font-semibold">Management Users</h1>
      <p>
        Global management identities administering this Tenant. Membership grants no Realm
        application identity.
      </p>
      {data.users.length === 0 ? (
        <p>No Management Users mapped to this Tenant.</p>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {data.users.map((user) => (
            <a
              key={user.user_id}
              className="space-y-2 rounded-xl border bg-card p-6"
              href={`/tenants/${tenantId}/users/${user.user_id}`}
            >
              <h2 className="text-xl font-semibold">{user.display_name}</h2>
              <p>{user.email ?? "No verified email"}</p>
              <p>
                {user.membership_role} · {user.status}
              </p>
            </a>
          ))}
        </div>
      )}
      {canManage && (
        <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Invite Management User</h2>
          <p>Invite Tenant membership. This creates no Realm User or Client access.</p>
          <InvitationForm tenantId={tenantId} onInvited={() => router.invalidate()} />
        </section>
      )}
      {canManage && (
        <section className="space-y-4 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Invitations</h2>
          {data.invitations.length === 0 ? (
            <p>No invitations yet.</p>
          ) : (
            data.invitations.map((invitation) => (
              <div className="space-y-3 border-b pb-4" key={invitation.id}>
                <h3 className="font-medium">{invitation.email}</h3>
                <p>
                  {invitation.intended_membership_role} · {invitation.status} · Expires{" "}
                  {invitation.expires_at}
                </p>
                {invitation.status === "pending" && (
                  <div className="flex flex-wrap gap-3">
                    <Button
                      variant="outline"
                      disabled={pending}
                      onClick={() =>
                        void action(() =>
                          resendManagementInvitation({
                            data: { tenantId, invitationId: invitation.id },
                          }),
                        )
                      }
                    >
                      Resend {invitation.email}
                    </Button>
                    <Button
                      variant="destructive"
                      disabled={pending}
                      onClick={() => {
                        if (window.confirm(`Revoke the invitation for ${invitation.email}?`))
                          void action(() =>
                            revokeManagementInvitation({
                              data: { tenantId, invitationId: invitation.id },
                            }),
                          );
                      }}
                    >
                      Revoke {invitation.email} Invitation
                    </Button>
                  </div>
                )}
              </div>
            ))
          )}
        </section>
      )}
      {message && <p role="status">{message}</p>}
    </ConsoleShell>
  );
}
export function ManagementUserDetail({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementUser>>;
}) {
  return (
    <ManagementUserDetailContent
      key={`${data.tenant.tenant_id}:${data.user.user_id}`}
      data={data}
    />
  );
}
function ManagementUserDetailContent({
  data,
}: {
  data: Awaited<ReturnType<typeof getManagementUser>>;
}) {
  const router = useRouter();
  const tenantId = data.tenant.tenant_id;
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const canManage = data.permissions.includes("user:write");
  const action = async (perform: () => Promise<{ error: string | null }>) => {
    setPending(true);
    setMessage(null);
    try {
      const result = await perform();
      setMessage(result.error ?? "Updated.");
      if (!result.error) await router.invalidate();
    } catch {
      setMessage("Unable to update this mapping. Try again.");
    } finally {
      setPending(false);
    }
  };
  return (
    <ConsoleShell data={data.console}>
      <a href={`/tenants/${tenantId}/users`}>Back to Management Users</a>
      <h1 className="text-3xl font-semibold">{data.user.display_name}</h1>
      <CopyValue value={data.user.user_id} label="Management User ID" />
      <p>{data.user.email ?? "No verified email"}</p>
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Tenant Membership</h2>
        <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-3">
          <dt>Membership Role</dt>
          <dd>{data.user.membership_role}</dd>
          <dt>Status</dt>
          <dd>{data.user.status}</dd>
          <dt>Joined</dt>
          <dd>{data.user.joined_at}</dd>
        </dl>
        <p>
          Removing this mapping removes this Tenant's authority and Group memberships. It does not
          delete the global User or revoke their other Tenant memberships.
        </p>
        {canManage && (
          <Button
            variant="destructive"
            disabled={pending}
            onClick={() => {
              if (!window.confirm(`Remove ${data.user.display_name} from this Tenant?`)) return;
              void action(async () => {
                const result = await revokeManagementUser({
                  data: { tenantId, userId: data.user.user_id },
                });
                if (!result.error) window.location.assign(`/tenants/${tenantId}/users`);
                return result;
              });
            }}
          >
            Remove From Tenant
          </Button>
        )}
      </section>
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Management Groups</h2>
        {!data.permissions.includes("group:read") ? (
          <p>You do not have permission to view Group membership.</p>
        ) : data.memberships.length === 0 ? (
          <p>No Group memberships in this Tenant.</p>
        ) : (
          data.memberships.map((group) => (
            <p key={group.id}>
              <a href={`/tenants/${tenantId}/groups/${group.id}`}>{group.name}</a> · {group.status}
            </p>
          ))
        )}
      </section>
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Management Roles</h2>
        {!data.permissions.includes("role:read") ? (
          <p>You do not have permission to view role grants.</p>
        ) : (
          <>
            {data.roles.length === 0 && <p>No direct role grants.</p>}
            {data.roles.map((role) => (
              <div
                className="flex flex-wrap items-center justify-between gap-3"
                key={role.mapping_id}
              >
                <p>
                  {role.role_code} · Direct · Resource Set {role.resource_set_id}
                </p>
                {canManage && (
                  <Button
                    variant="outline"
                    disabled={pending}
                    onClick={() =>
                      void action(() =>
                        revokeManagementUserRole({
                          data: { tenantId, mappingId: role.mapping_id },
                        }),
                      )
                    }
                  >
                    Revoke {role.role_code} Direct Grant
                  </Button>
                )}
              </div>
            ))}
            {data.inheritedRoles.map((role) => (
              <p key={role.mapping_id}>
                {role.role_code} · Inherited through{" "}
                <a href={`/tenants/${tenantId}/groups/${role.group_id}`}>
                  {data.memberships.find((group) => group.id === role.group_id)?.name ??
                    role.group_id}
                </a>{" "}
                · Resource Set {role.resource_set_id}. Remove the Group grant or membership to
                withdraw this authority.
              </p>
            ))}
          </>
        )}
      </section>
      {canManage && (
        <ManagementRoleGrant
          key={`${tenantId}:${data.user.user_id}`}
          tenantId={tenantId}
          subjectId={data.user.user_id}
          onGranted={() => router.invalidate()}
        />
      )}
      {message && <p role="status">{message}</p>}
    </ConsoleShell>
  );
}
