import { useState } from "react";
import { ConsoleShell } from "@/components/console-shell";
import { CopyValue } from "@/components/copy-value";
import { PairForm } from "@/components/pair-form";
import { Button } from "@/components/ui/button";
import { realmUserInput } from "@/lib/resource-schema";
import { realmHref } from "@/lib/client-schema";
import { UserSettings, IdentifierForm } from "./user-settings";
import {
  getRealmUsers,
  getRealmUser,
  createRealmUser,
  startRealmRecovery,
} from "@/server/realm-user.functions";

export function RealmUsers({ data }: { data: Awaited<ReturnType<typeof getRealmUsers>> }) {
  return (
    <RealmUsersContent
      key={`${data.tenantId ?? "standalone"}:${data.summary.realm.id}`}
      data={data}
    />
  );
}
function RealmUsersContent({ data }: { data: Awaited<ReturnType<typeof getRealmUsers>> }) {
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const base = realmHref(scope);
  return (
    <ConsoleShell data={data.console}>
      <a href={base} className="text-sm text-muted-foreground">
        Back to Realm
      </a>
      <h1 className="text-3xl font-semibold">Realm Users</h1>
      <p className="text-muted-foreground">
        Application identities belonging only to {data.summary.realm.name}.
      </p>
      {data.users.length === 0 ? (
        <p>No Realm Users yet.</p>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {data.users.map((user) => (
            <a
              key={user.id}
              className="space-y-3 rounded-xl border bg-card p-6"
              href={`${base}/users/${user.id}`}
            >
              <h2 className="text-xl font-semibold">{user.display_name}</h2>
              <p className="text-sm text-muted-foreground">{user.status}</p>
            </a>
          ))}
        </div>
      )}
      {data.canManage && (
        <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Create Realm User</h2>
          <p className="text-sm text-muted-foreground">
            The User receives an activation link and chooses their own password.
          </p>
          <PairForm
            nameLabel="Display Name"
            valueLabel="Email"
            nameSchema={realmUserInput.shape.display_name}
            valueSchema={realmUserInput.shape.email}
            submitLabel="Create Realm User"
            onSubmit={async ({ name, value }) => {
              const result = await createRealmUser({
                data: { scope, input: { display_name: name, email: value } },
              });
              if (result.id) window.location.assign(`${base}/users/${result.id}`);
              return result;
            }}
          />
        </section>
      )}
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
      {data.canManage && (
        <section className="max-w-xl space-y-5 rounded-xl border bg-card p-6">
          <h2 className="text-xl font-semibold">Profile and Lifecycle</h2>
          <UserSettings key={data.user.revision} scope={scope} user={data.user} />
          <h2 className="text-xl font-semibold">Add Identifier</h2>
          <IdentifierForm scope={scope} userId={data.user.id} />
        </section>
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
    </ConsoleShell>
  );
}
