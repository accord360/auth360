import { DeleteResourceAction } from "@/components/delete-resource-action";
import { deleteRealmUser } from "@/server/realm-user.functions";
import { SessionPanel } from "@/components/session-panel";
import { Link, useRouter } from "@tanstack/react-router";
import { ResourceDirectory } from "@/components/resource-directory";
import { DetailActionDialog } from "@auth360/identity-core-ui/components/detail-action-dialog";
import { useRef, useState } from "react";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { PairForm } from "@/components/pair-form";
import { Button } from "@auth360/identity-core-ui/components/button";
import { realmUserInput } from "@/lib/resource-schema";
import { realmHref } from "@/lib/client-schema";
import { UserSettings, IdentifierForm } from "./user-settings";
import {
  getRealmUserDirectory,
  getRealmUserContext,
  getRealmUser,
  createRealmUser,
  startRealmRecovery,
} from "@/server/realm-user.functions";

export function RealmUsers({ data }: { data: Awaited<ReturnType<typeof getRealmUserDirectory>> }) {
  const base = `${realmHref({ tenantId: data.tenantId, realmId: data.summary.realm.id })}/users`;
  return (
    <ConsoleShell data={data.console}>
      <ResourceDirectory
        key={`${base}:${JSON.stringify(data.query)}`}
        title="Realm Users"
        base={base}
        query={data.query}
        items={data.directory.items.map((user) => ({ ...user, name: user.display_name }))}
        nextCursor={data.directory.next_cursor}
        canCreate={data.canManage}
        createLabel="Create Realm User"
        columns={[
          {
            label: "Email",
            cell: (user) =>
              user.identifiers.find((i) => i.kind === "email" && i.is_primary)?.value ??
              user.identifiers.find((i) => i.kind === "email")?.value ??
              "No email",
          },
          {
            label: "Verification",
            cell: (user) => {
              const email =
                user.identifiers.find((i) => i.kind === "email" && i.is_primary) ??
                user.identifiers.find((i) => i.kind === "email");
              return email ? (email.verified ? "Verified" : "Unverified") : "No email";
            },
          },
          { label: "Status", cell: (user) => user.status },
          {
            label: "Credential",
            cell: (user) => (user.has_active_credential ? "Configured" : "Awaiting activation"),
          },
        ]}
      />
    </ConsoleShell>
  );
}
export function RealmUserEditor({
  data,
}: {
  data: Awaited<ReturnType<typeof getRealmUserContext>> | Awaited<ReturnType<typeof getRealmUser>>;
}) {
  const router = useRouter();
  const id = useRef<string | undefined>(undefined);
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const base = `${realmHref(scope)}/users`;
  const user = "user" in data ? data.user : undefined;
  return (
    <ConsoleShell data={data.console}>
      <h1 className="text-3xl font-semibold">
        {user ? `Edit ${user.display_name}` : "Create Realm User"}
      </h1>
      <section className="max-w-2xl rounded-xl border bg-card p-6">
        {user ? (
          <UserSettings key={user.id} scope={scope} user={user} />
        ) : (
          <>
            <p>The User receives an activation link and chooses their own password.</p>
            <PairForm
              key={base}
              nameLabel="Display Name"
              valueLabel="Email"
              nameSchema={realmUserInput.shape.display_name}
              valueSchema={realmUserInput.shape.email}
              submitLabel="Create Realm User"
              cancelHref={base}
              onSubmit={async ({ name, value }) => {
                const result = await createRealmUser({
                  data: { scope, input: { display_name: name, email: value } },
                });
                if (result.id) id.current = result.id;
                return result;
              }}
              onSuccess={async () => {
                await router.invalidate();
                await router.navigate({ to: String(`${base}/${id.current}`) });
              }}
            />
          </>
        )}
      </section>
    </ConsoleShell>
  );
}
export function RealmUserDetail({ data }: { data: Awaited<ReturnType<typeof getRealmUser>> }) {
  return <RealmUserDetailContent key={`${data.summary.realm.id}:${data.user.id}`} data={data} />;
}
function RealmUserDetailContent({ data }: { data: Awaited<ReturnType<typeof getRealmUser>> }) {
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  return (
    <ConsoleShell data={data.console}>
      <a href={`${realmHref(scope)}/users`} className="text-sm text-muted-foreground">
        Back to Realm Users
      </a>
      <h1 className="text-3xl font-semibold">{data.user.display_name}</h1>
      <CopyValue value={data.user.id} label="Realm User ID" />
      <section className="space-y-3 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Application Identity</h2>
        <p>Status: {data.user.status}</p>
        <p>
          {data.user.has_active_credential
            ? "A usable credential is configured."
            : "Waiting for the User to activate their credential."}
        </p>
        {data.user.identifiers.map((identifier) => (
          <p key={identifier.id}>
            {identifier.value}
            {identifier.is_primary ? " · Primary" : ""}
            {identifier.verified ? " · Verified" : ""}
          </p>
        ))}
      </section>
      <SessionPanel
        key={`${scope.realmId}:${data.user.id}`}
        scope={{ ...scope, realmUserId: data.user.id }}
        initial={data.sessions}
        userId={data.console.identity.userId}
      />
      {data.canManage && (
        <div className="flex gap-3">
          <Button asChild variant="outline">
            <Link to={String(`${realmHref(scope)}/users/${data.user.id}/edit`)}>
              Edit Realm User
            </Link>
          </Button>
          <DetailActionDialog
            action="Add Identifier"
            title="Add Identifier"
            description={`Add an identifier for ${data.user.display_name}.`}
          >
            {() => <IdentifierForm scope={scope} userId={data.user.id} />}
          </DetailActionDialog>
        </div>
      )}
      {data.canRecover && (
        <section className="space-y-4 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Activation and Recovery</h2>
          <p className="text-sm text-muted-foreground">
            Send a new link to the User's own address. Existing unconsumed links are replaced.
          </p>
          <Button
            disabled={pending}
            onClick={async () => {
              setPending(true);
              setMessage(null);
              try {
                const result = await startRealmRecovery({ data: { scope, userId: data.user.id } });
                setMessage(result.error ?? "Activation or recovery link sent.");
              } catch {
                setMessage("Unable to send this link. Try again.");
              } finally {
                setPending(false);
              }
            }}
          >
            {pending ? "Sending…" : "Send Activation or Recovery Link"}
          </Button>
          {message && <p role="status">{message}</p>}
        </section>
      )}
      {data.canManage && (
        <DeleteResourceAction
          kind="User"
          name={data.user.display_name}
          description="Remove group memberships, role grants and client access first. Deleting ends sign-in and sessions; historical audit records remain. Existing access tokens expire normally."
          onDelete={() => deleteRealmUser({ data: { scope, userId: data.user.id } })}
          returnTo={`${realmHref(scope)}/users`}
        />
      )}
    </ConsoleShell>
  );
}
