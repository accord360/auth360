import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { getSessions, revokeSession } from "@/server/operations.functions";
import { Button } from "@auth360/identity-core-ui/components/button";
import {
  Table,
  TableHeader,
  TableHead,
  TableBody,
  TableRow,
  TableCell,
} from "@auth360/identity-core-ui/components/table";
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogAction,
  AlertDialogCancel,
} from "@auth360/identity-core-ui/components/alert-dialog";

type Scope = { tenantId?: string; realmId: string; realmUserId: string };
export function SessionPanel({
  scope,
  initial,
  userId,
}: {
  scope?: Scope;
  initial: Awaited<ReturnType<typeof getSessions>>;
  userId: string;
}) {
  const [cursors, setCursors] = useState<Array<string | undefined>>([undefined]);
  const cursor = cursors.at(-1);
  const [selection, setSelection] = useState<{ id?: string; current?: boolean } | null>(null);
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["sessions", userId, scope?.tenantId, scope?.realmId, scope?.realmUserId, cursor],
    queryFn: () => getSessions({ data: { scope, cursor } }),
    initialData: cursor === undefined ? initial : undefined,
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  });
  async function revoke() {
    if (!selection) return;
    setPending(true);
    setMessage(null);
    try {
      const result = await revokeSession({ data: { scope, sessionId: selection.id } });
      if (result.error) setMessage(result.error);
      else if (!scope && (!selection.id || selection.current)) {
        window.location.assign("/auth/start");
        return;
      } else {
        setMessage("Sessions revoked.");
        await query.refetch();
        setSelection(null);
      }
    } catch {
      setMessage("Unable to revoke sessions. Try again.");
    } finally {
      setPending(false);
    }
  }
  const data = query.data;
  return (
    <section className="space-y-4 rounded-xl border bg-card p-6" aria-label="Sessions">
      <div className="flex flex-wrap justify-between gap-3">
        <h2 className="text-xl font-semibold">Sessions</h2>
        <div className="flex gap-2">
          <Button variant="outline" disabled={query.isFetching} onClick={() => query.refetch()}>
            Refresh Sessions
          </Button>
          <Button
            variant="destructive"
            disabled={
              pending || data?.state !== "available" || !data.value.can_revoke_all || query.isError
            }
            onClick={() => setSelection({})}
          >
            Revoke All Sessions
          </Button>
        </div>
      </div>
      <p className="text-sm text-muted-foreground">
        {scope
          ? "Revoking a session also ends its refresh authorization."
          : "These are your management account sessions. Revoking this session signs you out."}
      </p>
      {message && <p role="status">{message}</p>}
      {query.isError ? (
        <p role="alert">Sessions are unavailable. Use Refresh Sessions to retry.</p>
      ) : !data ? (
        <p role="status">Loading sessions…</p>
      ) : data.state !== "available" ? (
        <p>
          {data.state === "permission_required"
            ? "You do not have permission to view sessions."
            : "Sessions are temporarily unavailable. Retry using Refresh Sessions."}
        </p>
      ) : (
        <>
          {data.value.items.length === 0 ? (
            <p>No sessions found.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Method</TableHead>
                  <TableHead>Signed In (UTC)</TableHead>
                  <TableHead>Last Activity (UTC)</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.value.items.map((session) => (
                  <TableRow key={session.id} data-session-id={session.id}>
                    <TableCell>
                      {session.authentication_method}
                      {session.current && " · This session"}
                    </TableCell>
                    <TableCell>{session.authenticated_at.replace("T", " ").slice(0, 19)}</TableCell>
                    <TableCell>{session.last_activity_at.replace("T", " ").slice(0, 19)}</TableCell>
                    <TableCell>
                      {session.revoked_at
                        ? "Revoked"
                        : new Date(session.expires_at).getTime() <= Date.now()
                          ? "Expired"
                          : "Active"}
                    </TableCell>
                    <TableCell>
                      <Button
                        variant="outline"
                        disabled={Boolean(session.revoked_at) || pending || !data.value.can_revoke}
                        onClick={() => setSelection({ id: session.id, current: session.current })}
                      >
                        Revoke Session
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          <div className="flex gap-2">
            <Button
              variant="outline"
              disabled={cursors.length === 1 || query.isFetching}
              onClick={() => setCursors((c) => c.slice(0, -1))}
            >
              Previous Sessions
            </Button>
            <Button
              variant="outline"
              disabled={!data.value.next_cursor || query.isFetching}
              onClick={() => setCursors((c) => [...c, data.value.next_cursor ?? undefined])}
            >
              Next Sessions
            </Button>
          </div>
        </>
      )}
      <AlertDialog
        open={Boolean(selection)}
        onOpenChange={(open) => {
          if (!open && !pending) setSelection(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {selection?.id ? "Revoke this session?" : "Revoke all sessions?"}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {scope
                ? "The selected sessions and their refresh authorization will stop working."
                : "Affected account sessions will stop working. You may need to sign in again."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={pending}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={pending}
              onClick={(event) => {
                event.preventDefault();
                void revoke();
              }}
            >
              {pending ? "Revoking…" : "Confirm Revoke"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}
