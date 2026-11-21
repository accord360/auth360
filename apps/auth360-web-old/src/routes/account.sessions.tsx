import { createFileRoute } from "@tanstack/react-router";
import { getConsole } from "@/server/console.functions";
import { getSessions } from "@/server/operations.functions";
import { ConsoleShell } from "@/components/console-shell";
import { SessionPanel } from "@/components/session-panel";
export const Route = createFileRoute("/account/sessions")({
  loader: async () => ({ console: await getConsole(), sessions: await getSessions({ data: {} }) }),
  component: Page,
});
function Page() {
  const data = Route.useLoaderData();
  return (
    <ConsoleShell
      data={data.console}
      breadcrumbs={[{ label: "Overview", href: "/console" }, { label: "My Sessions" }]}
    >
      <h1 className="text-3xl font-semibold">My Sessions</h1>
      <SessionPanel
        key={data.console.identity.userId}
        initial={data.sessions}
        userId={data.console.identity.userId}
      />
    </ConsoleShell>
  );
}
