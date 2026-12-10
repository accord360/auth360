import { validationErrors, fieldLabel, msg } from "@auth360/ui-localization";
import { ViewerInstant } from "@auth360/ui-localization/instant";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { z } from "zod";
import {
  Button,
  Field,
  FieldLabel,
  FieldDescription,
  FieldError,
  Input,
  CopyValue,
} from "@auth360/identity-core-ui";
import type { Workspace } from "../server/platform.server";
import {
  changeMember,
  inviteMember,
  revokeInvitation,
  renameWorkspace,
  type Member,
  type Invitation,
} from "../server/platform.functions";
const roles = ["owner", "admin", "developer", "business_analyst", "viewer"] as const;
type Role = (typeof roles)[number];
const label = fieldLabel;
export function Settings({
  workspace,
  members,
  invitations,
}: {
  workspace: Workspace;
  members: Member[];
  invitations: Invitation[];
}) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const allowed = roles.filter((role) => workspace.role === "owner" || role !== "owner");
  async function refresh(ok: boolean, message: string) {
    if (ok) {
      setError("");
      setNotice(message);
    } else setError(msg("requestWasRejectedYourRoleOrWorkspaceMay"));
    await router.invalidate();
  }
  const nameForm = useForm({
    defaultValues: { name: workspace.name },
    validators: { onSubmit: z.object({ name: z.string().trim().min(1).max(120) }) },
    onSubmit: async ({ value }) => {
      try {
        const result = await renameWorkspace({
          data: { workspace: workspace.id, expected_revision: workspace.revision, ...value },
        });
        await refresh(result.ok, msg("workspaceUpdated"));
      } catch {
        setError(msg("workspaceUpdateUnavailable"));
      }
    },
  });
  const inviteForm = useForm({
    defaultValues: { email: "", role: "viewer" as Role },
    validators: {
      onSubmit: z.object({
        email: z.string().email(msg("enterValidEmailAddress")).max(320),
        role: z.enum(roles),
      }),
    },
    onSubmit: async ({ value }) => {
      try {
        const result = await inviteMember({
          data: { workspace: workspace.id, expected_revision: workspace.revision, ...value },
        });
        await refresh(result.ok, msg("invitationQueuedForDeliveryItExpiresInSeven"));
        if (result.ok) inviteForm.reset();
      } catch {
        setError(msg("invitationUnavailableSentence"));
      }
    },
  });
  return (
    <div className="mx-auto max-w-4xl py-4">
      <a className="text-primary" href={`/workspaces/${workspace.id}`}>
        {msg("backToNamedItemLink")}
        {workspace.name}
      </a>
      <h1 className="mt-8 text-3xl font-semibold">{msg("workspaceSettings")}</h1>
      <p className="mt-3 text-muted-foreground">
        {msg("workspaceRolesControlPlatformOperationsChangingOrRemoving")}
      </p>
      {notice && (
        <p role="status" className="mt-5">
          {notice}
        </p>
      )}
      {error && (
        <p role="alert" className="mt-5 text-destructive">
          {error}
        </p>
      )}
      {workspace.role === "owner" && (
        <form
          className="mt-8 space-y-4 rounded-xl border p-6"
          onSubmit={(e) => {
            e.preventDefault();
            void nameForm.handleSubmit();
          }}
        >
          <nameForm.Field name="name">
            {(field) => (
              <Field>
                <FieldLabel htmlFor="workspace-name">{msg("workspaceName")}</FieldLabel>
                <Input
                  id="workspace-name"
                  value={field.state.value}
                  onChange={(e) => field.handleChange(e.target.value)}
                  onBlur={field.handleBlur}
                />
                <FieldDescription>{msg("changesOnlyPlatformDisplayName")}</FieldDescription>
                <FieldError errors={validationErrors(field.state.meta.errors)} />
              </Field>
            )}
          </nameForm.Field>
          <nameForm.Subscribe selector={(s) => s.isSubmitting}>
            {(pending) => <Button disabled={pending}>{msg("saveName")}</Button>}
          </nameForm.Subscribe>
        </form>
      )}
      {workspace.kind === "personal" ? (
        <p className="mt-8 rounded-xl border p-6">
          {msg("yourPersonalWorkspaceStaysOwnedByYouAdditional")}
        </p>
      ) : (
        <>
          <section className="mt-10">
            <h2 className="text-xl font-semibold">{msg("members")}</h2>
            <div className="mt-4 space-y-4">
              {members.map((member) => (
                <MemberRow
                  key={`${member.principal_id}:${member.role}`}
                  member={member}
                  workspace={workspace}
                  allowed={allowed}
                  done={refresh}
                />
              ))}
            </div>
          </section>
          <section className="mt-10 rounded-xl border p-6">
            <h2 className="text-xl font-semibold">{msg("inviteCollaborator")}</h2>
            <form
              className="mt-5 space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                void inviteForm.handleSubmit();
              }}
            >
              <inviteForm.Field name="email">
                {(field) => (
                  <Field>
                    <FieldLabel htmlFor="invite-email">{msg("verifiedEmailAddress")}</FieldLabel>
                    <Input
                      type="email"
                      id="invite-email"
                      value={field.state.value}
                      onChange={(e) => field.handleChange(e.target.value)}
                      onBlur={field.handleBlur}
                    />
                    <FieldDescription>
                      {msg("recipientMustSignInWithVerifiedEmailAnd")}
                    </FieldDescription>
                    <FieldError errors={validationErrors(field.state.meta.errors)} />
                  </Field>
                )}
              </inviteForm.Field>
              <inviteForm.Field name="role">
                {(field) => (
                  <Field>
                    <FieldLabel htmlFor="invite-role">{msg("workspaceRole")}</FieldLabel>
                    <select
                      id="invite-role"
                      className="rounded-md border bg-background p-2"
                      value={field.state.value}
                      onChange={(e) => field.handleChange(e.target.value as Role)}
                    >
                      {allowed.map((role) => (
                        <option key={role} value={role}>
                          {label(role)}
                        </option>
                      ))}
                    </select>
                    <FieldDescription>
                      {msg("adminsCanManageNonOwnerMembershipsDevelopersOperate")}
                    </FieldDescription>
                    <FieldError errors={validationErrors(field.state.meta.errors)} />
                  </Field>
                )}
              </inviteForm.Field>
              <inviteForm.Subscribe selector={(s) => s.isSubmitting}>
                {(pending) => <Button disabled={pending}>{msg("sendInvitation")}</Button>}
              </inviteForm.Subscribe>
            </form>
          </section>
          <section className="mt-10">
            <h2 className="text-xl font-semibold">{msg("pendingInvitations")}</h2>
            {invitations.length === 0 ? (
              <p className="mt-3 text-muted-foreground">{msg("noPendingInvitations")}</p>
            ) : (
              <ul className="mt-4 space-y-3">
                {invitations.map((invite) => (
                  <li key={invite.id} className="rounded-xl border p-4">
                    <p>
                      {invite.recipient_email} · {label(invite.role)}
                    </p>
                    <p className="my-2 text-sm text-muted-foreground">
                      {msg("inlineExpires")}
                      {<ViewerInstant value={invite.expires_at} />}
                    </p>
                    {(workspace.role === "owner" || invite.role !== "owner") && (
                      <Button
                        variant="outline"
                        onClick={async () => {
                          try {
                            const result = await revokeInvitation({
                              data: {
                                workspace: workspace.id,
                                id: invite.id,
                                expected_revision: workspace.revision,
                              },
                            });
                            await refresh(result.ok, "Invitation revoked.");
                          } catch {
                            setError("Revocation unavailable.");
                          }
                        }}
                      >
                        {msg("revokeInvitation")}
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}
    </div>
  );
}
function MemberRow({
  member,
  workspace,
  allowed,
  done,
}: {
  member: Member;
  workspace: Workspace;
  allowed: Role[];
  done: (ok: boolean, message: string) => Promise<void>;
}) {
  const [error, setError] = useState("");
  const [remove, setRemove] = useState(false);
  const [removing, setRemoving] = useState(false);
  const editable = workspace.role === "owner" || member.role !== "owner";
  const form = useForm({
    defaultValues: { role: member.role as Role },
    validators: { onSubmit: z.object({ role: z.enum(roles) }) },
    onSubmit: async ({ value }) => {
      try {
        const result = await changeMember({
          data: {
            workspace: workspace.id,
            id: member.principal_id,
            role: value.role,
            expected_revision: workspace.revision,
          },
        });
        await done(result.ok, msg("roleUpdated"));
      } catch {
        setError(msg("roleUpdateUnavailable"));
      }
    },
  });
  return (
    <article className="rounded-xl border p-5">
      <h3 className="font-medium">{member.display_name}</h3>
      <div className="mt-2">
        <CopyValue value={member.principal_id} label={msg("memberIdentifier")} />
      </div>
      {editable ? (
        <form
          className="mt-4 flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            void form.handleSubmit();
          }}
        >
          <form.Field name="role">
            {(field) => (
              <Field>
                <FieldLabel htmlFor={`role-${member.principal_id}`}>{msg("role")}</FieldLabel>
                <select
                  id={`role-${member.principal_id}`}
                  className="rounded-md border bg-background p-2"
                  value={field.state.value}
                  onChange={(e) => field.handleChange(e.target.value as Role)}
                >
                  {allowed.map((role) => (
                    <option key={role} value={role}>
                      {label(role)}
                    </option>
                  ))}
                </select>
                <FieldError errors={validationErrors(field.state.meta.errors)} />
              </Field>
            )}
          </form.Field>
          <form.Subscribe selector={(s) => s.isSubmitting}>
            {(pending) => <Button disabled={pending}>{msg("saveRole")}</Button>}
          </form.Subscribe>
          <Button type="button" variant="outline" onClick={() => setRemove(true)}>
            {msg("removeMember")}
          </Button>
        </form>
      ) : (
        <p className="mt-3">{msg("ownerOnlyOwnerCanChangeMembership")}</p>
      )}
      {remove && (
        <div className="mt-4 rounded-lg border p-4">
          <p>{msg("removeWorkspaceMembershipSeparateProductAdministratorAccessRemains")}</p>
          <div className="mt-3 flex gap-3">
            <Button
              variant="destructive"
              disabled={removing}
              onClick={async () => {
                setRemoving(true);
                try {
                  const result = await changeMember({
                    data: {
                      workspace: workspace.id,
                      id: member.principal_id,
                      role: null,
                      expected_revision: workspace.revision,
                    },
                  });
                  await done(result.ok, "Member removed.");
                  setRemove(false);
                } catch {
                  setError("Member removal unavailable.");
                } finally {
                  setRemoving(false);
                }
              }}
            >
              {msg("confirmRemoval")}
            </Button>
            <Button variant="outline" disabled={removing} onClick={() => setRemove(false)}>
              {msg("cancel")}
            </Button>
          </div>
        </div>
      )}
      {error && <p role="alert">{error}</p>}
    </article>
  );
}
