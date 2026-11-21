import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { SelectionForm } from "@auth360/identity-core-ui/components/selection-form";
import { Button } from "@auth360/identity-core-ui/components/button";

type User = { id: string; display_name: string; status: string };
export function GroupMemberForm({
  users,
  members,
  usersState,
  usersHref,
  onSubmit,
  onRetry,
}: {
  users: User[];
  members: Array<{ realm_user_id: string }>;
  usersState: "available" | "permission_required" | "unavailable";
  usersHref: string;
  onSubmit: (userId: string) => Promise<{ error: string | null }>;
  onRetry: () => Promise<void>;
}) {
  const [retrying, setRetrying] = useState(false);
  if (usersState === "permission_required")
    return (
      <p role="status">
        You need permission to view Realm Users before you can select a member. Ask an administrator
        to grant User-read access in this Realm.
      </p>
    );
  if (usersState === "unavailable")
    return (
      <div className="space-y-3">
        <p role="alert">Unable to load Realm Users. Try again.</p>
        <Button
          variant="outline"
          disabled={retrying}
          onClick={async () => {
            setRetrying(true);
            try {
              await onRetry();
            } catch {
              // Keep the retryable unavailable state visible if the parent reload also fails.
            } finally {
              setRetrying(false);
            }
          }}
        >
          {retrying ? "Loading…" : "Retry Realm Users"}
        </Button>
      </div>
    );
  const remaining = users.filter(
    (user) => !members.some((member) => member.realm_user_id === user.id),
  );
  const active = remaining.filter((user) => user.status === "active");
  const pending = remaining.filter((user) => user.status === "claim_required");
  return (
    <div className="space-y-4">
      {active.length > 0 ? (
        <>
          <p className="text-sm text-muted-foreground">
            Only active Realm Users who are not already members can be added.
          </p>
          <SelectionForm
            label="Realm User"
            options={active.map((user) => [user.id, user.display_name] as const)}
            submitLabel="Add Member"
            onSubmit={onSubmit}
          />
        </>
      ) : (
        <p role="status">
          {users.length === 0
            ? "No Realm Users are available. Create a Realm User and complete activation before adding a member."
            : remaining.length === 0
              ? "All available Realm Users are already members of this Group."
              : "No active Realm Users are available to add. Users awaiting activation must complete it first; disabled Users must be re-enabled."}
        </p>
      )}
      {pending.length > 0 && (
        <section
          className="space-y-2 rounded-lg border bg-muted/40 p-4"
          aria-label="Users awaiting activation"
        >
          <h3 className="font-medium">Awaiting Activation</h3>
          <p className="text-sm text-muted-foreground">
            The User must open their activation link and set their password. An authorized
            administrator can send another link from the User's Activation and Recovery section.
          </p>
          <ul className="space-y-2">
            {pending.slice(0, 5).map((user) => (
              <li key={user.id}>
                <Link className="text-sm underline" to={String(`${usersHref}/${user.id}`)}>
                  Review {user.display_name}
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}
      <Link className="block text-sm underline" to={String(usersHref)}>
        View Realm Users
      </Link>
    </div>
  );
}
