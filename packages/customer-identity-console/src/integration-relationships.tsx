import { msg } from "@auth360/ui-localization";
import { Button } from "@auth360/identity-core-ui";
import type { Page } from "./models";

export function permissionName(scope: string) {
  return (
    (
      {
        openid: msg("confirmAccountIdentity"),
        email: msg("viewAccountEmail"),
        profile: msg("viewAccountProfile"),
        refresh_token: msg("keepServiceConnected"),
        offline_access: msg("keepServiceConnected"),
        "https://www.googleapis.com/auth/calendar.freebusy": msg("checkCalendarAvailability"),
        "https://www.googleapis.com/auth/calendar.readonly": msg("readCalendarEvents"),
        "https://www.googleapis.com/auth/gmail.readonly": msg("readEmail"),
        "https://www.googleapis.com/auth/gmail.compose": msg("createDraftsAndSendEmail"),
        "https://www.googleapis.com/auth/gmail.send": msg("sendEmail"),
      } as Record<string, string>
    )[scope] ?? scope
  );
}
export function IntegrationRelationships({ page }: { page: Page }) {
  const value = page.integrations;
  if (!value || page.operationId === "connector_list") return null;
  const base = `${page.path.split("/identity-directories/")[0]}/identity-directories/${page.directory}`;
  return (
    <section className="console-panel mb-6" aria-label={msg("applicationAndConnectedServices")}>
      <div className="mb-4">
        <h2 className="text-base font-semibold">
          {page.operationId === "connector_read"
            ? msg("usedByApplications")
            : msg("agentAndConnectedServices")}
        </h2>
        <p className="mt-1 text-sm text-muted-foreground">
          {msg("configuredPermissionAllowancesCustomersSeparatelyApproveAccessTo")}
        </p>
      </div>
      {value.state !== "available" ? (
        <p role="status">
          {value.state === "forbidden"
            ? msg("youDoNotHavePermissionToInspectAgent")
            : msg("applicationRelationshipsAreUnavailableReloadToTryAgain")}
        </p>
      ) : !value.agents.length ? (
        <p className="text-sm text-muted-foreground">{msg("noAgentRelationshipIsConfigured")}</p>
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
                  {agent.enabled ? msg("agentEnabled") : msg("agentDisabled")}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {page.operationId !== "admin_client_read" && (
                  <Button asChild size="sm" variant="outline">
                    <a href={`${base}/clients/${agent.clientId}`}>{msg("viewApplication")}</a>
                  </Button>
                )}
                <Button asChild size="sm" variant="outline">
                  <a href={`${base}/agents/${agent.id}/bindings`}>
                    {msg("manageConnectedServices")}
                  </a>
                </Button>
              </div>
            </div>
            {!agent.services.length && (
              <p className="mt-3 text-sm">{msg("noConnectedServicesAreConfiguredForAgent")}</p>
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
                    {service.enabled ? msg("allowed") : msg("disabled")}
                    {msg("spacedApprovalLabel")}{" "}
                    {service.seconds % 3600 === 0
                      ? msg("durationHours", { v0: service.seconds / 3600 })
                      : service.seconds % 60 === 0
                        ? msg("durationMinutes", { v0: service.seconds / 60 })
                        : msg("durationSeconds", { v0: service.seconds })}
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
