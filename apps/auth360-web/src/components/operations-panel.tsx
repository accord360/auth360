import { CopyValue } from "./copy-value";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { getOperations } from "@/server/operations.functions";
import { Button } from "./ui/button";
import { Table, TableHeader, TableHead, TableBody, TableRow, TableCell } from "./ui/table";

type Scope = { tenantId?: string; realmId?: string };
export function OperationsPanel({
  scope,
  initial,
}: {
  scope: Scope;
  initial: Awaited<ReturnType<typeof getOperations>>;
}) {
  const [cursors, setCursors] = useState<Array<string | undefined>>([undefined]);
  const cursor = cursors.at(-1);
  const query = useQuery({
    queryKey: ["operations", scope.tenantId, scope.realmId, cursor],
    queryFn: () => getOperations({ data: { ...scope, query: { cursor } } }),
    initialData: cursor === undefined ? initial : undefined,
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
    staleTime: 15_000,
  });
  const data = query.data;
  const base = scope.realmId
    ? scope.tenantId
      ? `/tenants/${scope.tenantId}/realms/${scope.realmId}`
      : `/realm/${scope.realmId}`
    : `/tenants/${scope.tenantId}`;
  if (query.isError)
    return (
      <section role="alert" className="rounded-xl border bg-card p-6">
        Unable to refresh operational data.{" "}
        <Button variant="outline" onClick={() => query.refetch()}>
          Retry
        </Button>
      </section>
    );
  if (!data) return <p role="status">Loading operational data…</p>;
  return (
    <div className="space-y-6">
      <section
        aria-label="Resource summaries"
        className={`grid gap-4 sm:grid-cols-2 ${scope.realmId ? "xl:grid-cols-5" : "lg:grid-cols-3"}`}
      >
        {data.summary.state === "available" ? (
          data.summary.value.sections.map((section) => (
            <div key={section.code} className="rounded-xl border bg-card p-5">
              <h2 className="capitalize text-sm text-muted-foreground">{section.code}</h2>
              {section.state === "available" ? (
                <>
                  <p className="my-2 text-3xl font-semibold">{section.count}</p>
                  <Link className="text-sm underline" to={String(`${base}/${section.code}`)}>
                    View {section.code}
                  </Link>
                </>
              ) : (
                <p className="mt-3 text-sm">
                  {section.state === "permission_required"
                    ? "Permission required"
                    : "Temporarily unavailable"}
                </p>
              )}
            </div>
          ))
        ) : (
          <p>
            {data.summary.state === "permission_required"
              ? "Summary permission required."
              : "Summaries are temporarily unavailable."}
          </p>
        )}
      </section>
      <section className="space-y-4 rounded-xl border bg-card p-6" aria-label="Recent activity">
        <div className="flex items-center justify-between gap-3">
          <h2 className="text-xl font-semibold">Recent Activity</h2>
          <Button variant="outline" disabled={query.isFetching} onClick={() => query.refetch()}>
            Refresh Activity
          </Button>
        </div>
        {data.history.state !== "available" ? (
          <p>
            {data.history.state === "permission_required"
              ? "You do not have permission to view activity."
              : "Activity is temporarily unavailable. Retry using Refresh Activity."}
          </p>
        ) : data.history.value.items.length === 0 ? (
          <p className="text-muted-foreground">No activity on this page.</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Event</TableHead>
                <TableHead>Actor</TableHead>
                <TableHead>Target</TableHead>
                <TableHead>Outcome</TableHead>
                <TableHead>Time</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.history.value.items.map((event) => (
                <TableRow key={event.id}>
                  <TableCell>{event.event_type.replaceAll("_", " ")}</TableCell>
                  <TableCell>
                    <div className="space-y-1">
                      <p>{event.plane === "management" ? "Management User" : "Realm User"}</p>
                      {event.actor_id ? (
                        <div className="max-w-64 whitespace-normal">
                          <CopyValue value={event.actor_id} label="Actor ID" />
                        </div>
                      ) : (
                        <p className="text-muted-foreground">Anonymous</p>
                      )}
                    </div>
                  </TableCell>
                  <TableCell>{event.target_kind.replaceAll("_", " ")}</TableCell>
                  <TableCell>{event.outcome}</TableCell>
                  <TableCell>
                    <time dateTime={event.occurred_at}>
                      {event.occurred_at.replace("T", " ").slice(0, 19)} UTC
                    </time>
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
            Previous Activity
          </Button>
          <Button
            variant="outline"
            disabled={
              data.history.state !== "available" ||
              !data.history.value.next_cursor ||
              query.isFetching
            }
            onClick={() => {
              const next =
                data.history.state === "available" ? data.history.value.next_cursor : undefined;
              if (next) setCursors((c) => [...c, next]);
            }}
          >
            Next Activity
          </Button>
        </div>
      </section>
    </div>
  );
}
