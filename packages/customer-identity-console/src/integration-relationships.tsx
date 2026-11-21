import { Button } from "@auth360/identity-core-ui";
import type { Page } from "./models";

export function permissionName(scope: string) {
  return (
    (
      {
        openid: "Confirm account identity",
        email: "View account email",
        profile: "View account profile",
        refresh_token: "Keep the service connected",
        offline_access: "Keep the service connected",
        "https://www.googleapis.com/auth/calendar.freebusy": "Check calendar availability",
        "https://www.googleapis.com/auth/calendar.readonly": "Read calendar events",
        "https://www.googleapis.com/auth/gmail.readonly": "Read email",
        "https://www.googleapis.com/auth/gmail.compose": "Create drafts and send email",
        "https://www.googleapis.com/auth/gmail.send": "Send email",
      } as Record<string, string>
    )[scope] ?? scope
  );
}
export function IntegrationRelationships({ page }: { page: Page }) {
  const value = page.integrations;
  if (!value || page.operationId === "connector_list") return null;
  const base = `${page.path.split("/identity-directories/")[0]}/identity-directories/${page.directory}`;
  return (
    <section className="console-panel mb-6" aria-label="Application and connected services">
      <div className="mb-4">
        <h2 className="text-base font-semibold">
          {page.operationId === "connector_read"
            ? "Used by applications"
            : "Agent and connected services"}
        </h2>
        <p className="mt-1 text-sm text-muted-foreground">
          Configured permission allowances. Customers separately approve access to their own
          accounts.
        </p>
      </div>
      {value.state !== "available" ? (
        <p role="status">
          {value.state === "forbidden"
            ? "You do not have permission to inspect agent relationships."
            : "Application relationships are unavailable. Reload to try again."}
        </p>
      ) : !value.agents.length ? (
        <p className="text-sm text-muted-foreground">No agent relationship is configured.</p>
      ) : (
        value.agents.map((agent) => (
          <article key={agent.id} className="rounded-lg border p-4 mb-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <a
                  className="font-semibold text-primary underline"
                  href={`${base}/agents/${agent.id}`}
                >
                  {agent.name}
                </a>
                <p className="text-xs text-muted-foreground">
                  {agent.enabled ? "Agent enabled" : "Agent disabled"}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {page.operationId !== "admin_client_read" && (
                  <Button asChild size="sm" variant="outline">
                    <a href={`${base}/clients/${agent.clientId}`}>View application</a>
                  </Button>
                )}
                <Button asChild size="sm" variant="outline">
                  <a href={`${base}/agents/${agent.id}/bindings`}>Manage connected services</a>
                </Button>
              </div>
            </div>
            {!agent.services.length && (
              <p className="mt-3 text-sm">No connected services are configured for this agent.</p>
            )}
            <ul className="mt-3 divide-y">
              {agent.services.map((service) => (
                <li key={service.id} className="py-3">
                  <a
                    className="font-medium text-primary underline"
                    href={`${base}/connectors/${service.id}`}
                  >
                    {service.name}
                  </a>
                  <p className="my-1 text-xs text-muted-foreground">
                    {service.enabled ? "Allowed" : "Disabled"} · Approval:{" "}
                    {service.seconds % 3600 === 0
                      ? `${service.seconds / 3600} hours`
                      : service.seconds % 60 === 0
                        ? `${service.seconds / 60} minutes`
                        : `${service.seconds} seconds`}
                  </p>
                  <ul className="flex flex-wrap gap-2">
                    {service.scopes.map((scope) => (
                      <li key={scope} className="rounded bg-muted px-2 py-1 text-xs" title={scope}>
                        {permissionName(scope)}
                      </li>
                    ))}
                  </ul>
                </li>
              ))}
            </ul>
          </article>
        ))
      )}
    </section>
  );
}
