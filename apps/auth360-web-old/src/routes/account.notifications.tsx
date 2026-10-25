import { createFileRoute } from "@tanstack/react-router";
import { getConsole } from "@/server/console.functions";
import { ConsoleShell } from "@/components/console-shell";
import { NotificationInbox } from "@/components/notification-center";
export const Route = createFileRoute("/account/notifications")({
  loader: () => getConsole(),
  component: Page,
});
function Page() {
  const data = Route.useLoaderData();
  return (
    <ConsoleShell
      data={data}
      breadcrumbs={[{ label: "Overview", href: "/console" }, { label: "Notifications" }]}
    >
      <NotificationInbox
        key={data.identity.userId}
        initial={data.notifications}
        userId={data.identity.userId}
      />
    </ConsoleShell>
  );
}
