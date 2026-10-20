import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useRouter } from "@tanstack/react-router";
import { z } from "zod";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@/components/copy-value";
import { TextField, ChoiceField, BooleanField } from "@/components/form-fields";
import { FieldGroup, FieldError } from "@/components/ui/field";
import { Button } from "@/components/ui/button";
import { PairForm } from "@/components/pair-form";
import { realmHref, type ClientScope } from "@/lib/client-schema";
import { realmUserId } from "@/lib/resource-schema";
import { groupId } from "@/lib/group-schema";
import { permissionInput, roleInput } from "@/lib/role-schema";
import {
  getRoles,
  createRole,
  updateRole,
  deleteRole,
  definePermission,
  grantUserRole,
  revokeUserRole,
  grantGroupRole,
  revokeGroupRole,
  getEffectiveAuthority,
} from "@/server/role.functions";

type Role = Awaited<ReturnType<typeof getRoles>>["roles"][number];
function RoleForm({
  scope,
  permissions,
  role,
}: {
  scope: ClientScope;
  permissions: string[];
  role?: Role;
}) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const form = useForm({
    defaultValues: {
      code: role?.code ?? "",
      name: role?.name ?? "",
      description: role?.description ?? "",
      permissions: role?.permissions ?? ([] as string[]),
    },
    validators: { onChange: roleInput },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const result = role
          ? await updateRole({
              data: {
                scope,
                roleId: role.id,
                input: {
                  name: value.name,
                  description: value.description,
                  permissions: value.permissions,
                  expected_revision: role.revision,
                },
              },
            })
          : await createRole({ data: { scope, input: value } });
        setMessage(result.error ?? "Saved.");
        if (!result.error) {
          if (!role) form.reset();
          await router.invalidate();
        }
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
      <FieldGroup>
        {(["code", "name", "description"] as const).map((name) => (
          <form.Field name={name} key={name}>
            {(field) => (
              <TextField
                label={
                  name === "code" ? "Role Code" : name === "name" ? "Role Name" : "Role Description"
                }
                disabled={name === "code" && Boolean(role)}
                value={field.state.value}
                onChange={(event) => field.handleChange(event.target.value)}
                onBlur={field.handleBlur}
                errors={field.state.meta.errors}
              />
            )}
          </form.Field>
        ))}
        <fieldset className="space-y-3">
          <legend className="mb-3 font-medium">Application Permissions</legend>
          {permissions.length === 0 && <p>Define an application permission first.</p>}
          <form.Field name="permissions">
            {(field) => (
              <>
                {permissions.map((permission) => (
                  <BooleanField
                    key={permission}
                    label={permission}
                    value={field.state.value.includes(permission)}
                    onChange={(checked) =>
                      field.handleChange(
                        checked
                          ? [...field.state.value, permission]
                          : field.state.value.filter((value) => value !== permission),
                      )
                    }
                  />
                ))}
                <FieldError errors={field.state.meta.errors} />
              </>
            )}
          </form.Field>
        </fieldset>
      </FieldGroup>
      {message && <p role="status">{message}</p>}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, pending]) => (
          <Button type="submit" disabled={!canSubmit || pending}>
            {pending ? "Saving…" : role ? "Save Role" : "Create Role"}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
function RoleGrant({
  scope,
  roleId,
  group,
  onChanged,
}: {
  scope: ClientScope;
  roleId: string;
  group: boolean;
  onChanged: () => void;
}) {
  const [message, setMessage] = useState<string | null>(null);
  const schema = z.object({
    subjectId: group ? groupId : realmUserId,
    operation: z.enum(["grant", "revoke"]),
  });
  const form = useForm({
    defaultValues: { subjectId: "", operation: "grant" as "grant" | "revoke" },
    validators: { onChange: schema },
    onSubmit: async ({ value }) => {
      setMessage(null);
      try {
        const perform = group
          ? value.operation === "grant"
            ? grantGroupRole
            : revokeGroupRole
          : value.operation === "grant"
            ? grantUserRole
            : revokeUserRole;
        const result = await perform({ data: { scope, roleId, subjectId: value.subjectId } });
        if (!result.error) onChanged();
        setMessage(
          result.error ?? (value.operation === "grant" ? "Role granted." : "Role revoked."),
        );
      } catch {
        setMessage("Unable to update this grant. Try again.");
      }
    },
  });
  return (
    <form
      className="space-y-4"
      onSubmit={(event) => {
        event.preventDefault();
        void form.handleSubmit();
      }}
    >
      <FieldGroup>
        <form.Field name="subjectId">
          {(field) => (
            <TextField
              label={group ? "Realm Group ID" : "Realm User ID"}
              value={field.state.value}
              onChange={(event) => field.handleChange(event.target.value)}
              onBlur={field.handleBlur}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
        <form.Field name="operation">
          {(field) => (
            <ChoiceField
              label={group ? "Group Role Action" : "User Role Action"}
              value={field.state.value}
              onChange={(value) => field.handleChange(value as "grant" | "revoke")}
              options={[
                ["grant", "Grant"],
                ["revoke", "Revoke"],
              ]}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
      </FieldGroup>
      {message && <p role="status">{message}</p>}
      <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
        {([canSubmit, pending]) => (
          <Button variant="outline" type="submit" disabled={!canSubmit || pending}>
            {pending ? "Saving…" : group ? "Apply Group Role Action" : "Apply User Role Action"}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
function AuthorityPreview({ scope }: { scope: ClientScope }) {
  const [authority, setAuthority] = useState<Awaited<
    ReturnType<typeof getEffectiveAuthority>
  > | null>(null);
  const [error, setError] = useState<string | null>(null);
  const form = useForm({
    defaultValues: { userId: "" },
    validators: { onChange: z.object({ userId: realmUserId }) },
    onSubmit: async ({ value }) => {
      setAuthority(null);
      setError(null);
      try {
        setAuthority(await getEffectiveAuthority({ data: { scope, userId: value.userId } }));
      } catch {
        setError(
          "Unable to load this User's application authority. Check the Realm User ID and your permission.",
        );
      }
    },
  });
  return (
    <section className="space-y-5 rounded-xl border bg-card p-6">
      <h2 className="text-xl font-semibold">Effective Application Authority</h2>
      <p className="text-sm text-muted-foreground">
        This preview uses the same API resolution as issued tokens. Direct roles and roles inherited
        from active Groups are shown separately.
      </p>
      <form
        className="max-w-xl space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          void form.handleSubmit();
        }}
      >
        <form.Field name="userId">
          {(field) => (
            <TextField
              label="Preview Realm User ID"
              value={field.state.value}
              onChange={(event) => {
                setAuthority(null);
                field.handleChange(event.target.value);
              }}
              onBlur={field.handleBlur}
              errors={field.state.meta.errors}
            />
          )}
        </form.Field>
        <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
          {([canSubmit, pending]) => (
            <Button type="submit" disabled={!canSubmit || pending}>
              {pending ? "Loading…" : "Preview Authority"}
            </Button>
          )}
        </form.Subscribe>
      </form>
      {error && <p role="alert">{error}</p>}
      {authority && (
        <div className="space-y-3 break-all">
          <p>Realm User: {authority.realm_user_id}</p>
          <p>Direct roles: {authority.direct_roles.join(", ") || "None"}</p>
          <p>Group-derived roles: {authority.group_roles.join(", ") || "None"}</p>
          <p>Effective permissions: {authority.permissions.join(", ") || "None"}</p>
        </div>
      )}
    </section>
  );
}
export function Roles({ data }: { data: Awaited<ReturnType<typeof getRoles>> }) {
  return (
    <RolesContent key={`${data.tenantId ?? "standalone"}:${data.summary.realm.id}`} data={data} />
  );
}
function RolesContent({ data }: { data: Awaited<ReturnType<typeof getRoles>> }) {
  const router = useRouter();
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const [error, setError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [authorityRevision, setAuthorityRevision] = useState(0);
  return (
    <ConsoleShell data={data.console}>
      <a href={realmHref(scope)}>Back to Realm</a>
      <h1 className="text-3xl font-semibold">Realm Roles and Permissions</h1>
      <p>Application roles stay within this Realm and grant no management authority.</p>
      <AuthorityPreview
        key={`${authorityRevision}:${data.roles.map((role) => `${role.id}:${role.revision}`).join(",")}`}
        scope={scope}
      />
      <section className="space-y-5 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Application Permissions</h2>
        {data.permissions.length === 0 ? (
          <p>No application permissions defined.</p>
        ) : (
          data.permissions.map((permission) => (
            <p key={permission.code}>
              {permission.code} · {permission.description}
            </p>
          ))
        )}
        <div className="max-w-xl">
          <PairForm
            nameLabel="Permission Code"
            valueLabel="Permission Description"
            nameSchema={permissionInput.shape.code}
            valueSchema={permissionInput.shape.description}
            submitLabel="Define Permission"
            onSubmit={async ({ name, value }) => {
              const result = await definePermission({
                data: { scope, input: { code: name, description: value } },
              });
              if (!result.error) await router.invalidate();
              return result;
            }}
          />
        </div>
      </section>
      <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Create Application Role</h2>
        <RoleForm
          scope={scope}
          permissions={data.permissions.map((permission) => permission.code)}
        />
      </section>
      {data.roles.length === 0 && <p>No application roles yet.</p>}
      {data.roles.map((role) => (
        <section key={role.id} className="space-y-6 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">{role.name}</h2>
          <CopyValue value={role.id} label={`${role.name} Role ID`} />
          <div className="max-w-xl">
            <RoleForm
              key={role.revision}
              scope={scope}
              role={role}
              permissions={data.permissions.map((permission) => permission.code)}
            />
          </div>
          <div className="grid gap-6 md:grid-cols-2">
            <RoleGrant
              scope={scope}
              roleId={role.id}
              group={false}
              onChanged={() => setAuthorityRevision((revision) => revision + 1)}
            />
            <RoleGrant
              scope={scope}
              roleId={role.id}
              group
              onChanged={() => setAuthorityRevision((revision) => revision + 1)}
            />
          </div>
          <Button
            variant="destructive"
            disabled={deleting}
            onClick={async () => {
              if (!window.confirm(`Delete ${role.name}? Active grants must be removed first.`))
                return;
              setDeleting(true);
              setError(null);
              try {
                const result = await deleteRole({ data: { scope, roleId: role.id } });
                setError(result.error);
                if (!result.error) await router.invalidate();
              } catch {
                setError("Unable to delete this role. Try again.");
              } finally {
                setDeleting(false);
              }
            }}
          >
            Delete {role.name}
          </Button>
        </section>
      ))}
      {error && <p role="alert">{error}</p>}
    </ConsoleShell>
  );
}
