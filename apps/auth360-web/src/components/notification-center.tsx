import { useQuery } from "@tanstack/react-query";
import { Bell } from "lucide-react";
import { Link, useRouter } from "@tanstack/react-router";
import { useState } from "react";
import { getNotifications, markNotification } from "@/server/operations.functions";
import type { ConsoleData } from "./console-shell";
import { Button } from "@auth360/identity-core-ui/components/button";
import { Badge } from "@auth360/identity-core-ui/components/badge";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@auth360/identity-core-ui/components/dropdown-menu";

export function NotificationBell({ data }: { data: ConsoleData }) {
  const query = useQuery({
    queryKey: ["notifications", data.identity.userId],
    queryFn: () => getNotifications(),
    initialData: data.notifications ?? undefined,
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
    staleTime: 15_000,
  });
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="icon"
          className="relative ml-auto"
          aria-label={
            query.isError
              ? "Notifications unavailable"
              : `Notifications${query.data ? `: ${query.data.unread_count} unread` : ""}`
          }
        >
          <Bell />
          {!query.isError && Boolean(query.data?.unread_count) && (
            <span className="absolute right-0 top-0 size-2 rounded-full bg-primary" />
          )}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-80">
        <DropdownMenuLabel>
          Notifications{" "}
          {!query.isError && query.data && (
            <Badge variant="secondary">{query.data.unread_count} unread</Badge>
          )}
        </DropdownMenuLabel>
        {query.isError ? (
          <DropdownMenuItem onSelect={() => query.refetch()}>
            Unable to load notifications. Retry
          </DropdownMenuItem>
        ) : (
          query.data?.items.slice(0, 5).map((notice) => (
            <DropdownMenuItem key={notice.id} asChild>
              <Link to="/account/notifications">
                {notice.title}
                {!notice.read_at && " · Unread"}
              </Link>
            </DropdownMenuItem>
          ))
        )}
        {query.data?.items.length === 0 && (
          <DropdownMenuLabel className="font-normal">You're all caught up.</DropdownMenuLabel>
        )}
        <DropdownMenuItem asChild>
          <Link to="/account/notifications">Open Notification Inbox</Link>
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
export function NotificationInbox({
  initial,
  userId,
}: {
  initial: Awaited<ReturnType<typeof getNotifications>> | null;
  userId: string;
}) {
  const [cursor, setCursor] = useState<string | undefined>();
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const router = useRouter();
  const query = useQuery({
    queryKey: ["notification-inbox", userId, cursor],
    queryFn: () => getNotifications({ data: { cursor } }),
    initialData: cursor === undefined ? (initial ?? undefined) : undefined,
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  });
  async function read(id?: string) {
    setPending(true);
    setError(null);
    try {
      const result = await markNotification({ data: { id } });
      if (result.error) setError(result.error);
      else {
        await query.refetch();
        await router.invalidate();
      }
    } catch {
      setError("Unable to save read state. Try again.");
    } finally {
      setPending(false);
    }
  }
  return (
    <section className="space-y-5 rounded-xl border bg-card p-6">
      <div className="flex flex-wrap justify-between gap-3">
        <h1 className="text-2xl font-semibold">Notifications</h1>
        <div className="flex gap-2">
          <Button variant="outline" disabled={query.isFetching} onClick={() => query.refetch()}>
            Refresh Notifications
          </Button>
          <Button
            disabled={pending || !query.data?.unread_count || query.isError}
            onClick={() => read()}
          >
            Mark All Read
          </Button>
        </div>
      </div>
      {error && <p role="alert">{error}</p>}
      {query.isError ? (
        <p role="alert">Notifications are unavailable. Use Refresh Notifications to retry.</p>
      ) : !query.data ? (
        <p role="status">Loading notifications…</p>
      ) : (
        <>
          <p className="text-muted-foreground">{query.data.unread_count} unread</p>
          {query.data.items.length === 0 ? (
            <p>You're all caught up.</p>
          ) : (
            <ul className="divide-y">
              {query.data.items.map((notice) => (
                <li
                  className="flex flex-wrap items-center justify-between gap-4 py-5"
                  key={notice.id}
                  data-notification-id={notice.id}
                >
                  <div>
                    <Link className="font-medium underline" to={String(notice.href)}>
                      {notice.title}
                    </Link>
                    <p className="mt-1 text-sm text-muted-foreground">
                      {notice.kind === "setup"
                        ? "Open the Realm to review its setup checklist."
                        : "Review the source context for recorded security activity."}
                    </p>
                  </div>
                  {notice.read_at ? (
                    <Badge variant="secondary">Read</Badge>
                  ) : (
                    <Button variant="outline" disabled={pending} onClick={() => read(notice.id)}>
                      Mark Read
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
          <div className="flex gap-2">
            <Button
              variant="outline"
              disabled={!cursor || query.isFetching}
              onClick={() => setCursor(undefined)}
            >
              Newest Notifications
            </Button>
            <Button
              variant="outline"
              disabled={!query.data.next_cursor || query.isFetching}
              onClick={() => setCursor(query.data?.next_cursor ?? undefined)}
            >
              Older Notifications
            </Button>
          </div>
        </>
      )}
    </section>
  );
}
