import { msg, number } from "@auth360/ui-localization";
import { useEffect, useRef } from "react";
import { ArrowUpRight, Plus, Plug, Search } from "lucide-react";
import { Button, CopyValue, Field, FieldLabel, Input } from "@auth360/identity-core-ui";
import { permissionName } from "./integration-relationships";
import type { Page, Json } from "./models";

// Protocol kinds select artwork only; Connected app entities come from the API.
const artworkByKind: Record<string, string> = {
  salesforce: "salesforce",
  google_gmail: "gmail",
  google_calendar: "googlecalendar",
};
export function ProviderCatalog({
  page,
  items,
  nativeBase,
}: {
  page: Page;
  items: Record<string, Json>[];
  nativeBase: string;
}) {
  const searchTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(searchTimer.current), []);
  const catalogPath = page.path.split("/connectors")[0] + "/connectors";
  const scalar = (value: Json | undefined) => (typeof value === "string" ? value : "");
  const next =
    !Array.isArray(page.data) && page.data && typeof page.data === "object"
      ? scalar(page.data.next_cursor)
      : "";
  const canCreate = page.actions.some((action) => action.id === "connector_create");
  const create = (kind: string) =>
    `${nativeBase}/connector_create?identity_directory_id=${page.directory}&kind=${kind}`;
  const data =
    !Array.isArray(page.data) && page.data && typeof page.data === "object" ? page.data : {};
  const apps = (Array.isArray(data.connected_apps) ? data.connected_apps : [])
    .filter(
      (value): value is Record<string, Json> =>
        !!value && !Array.isArray(value) && typeof value === "object",
    )
    .map((value) => ({
      id: scalar(value.id),
      name: scalar(value.name),
      kind: scalar(value.kind),
      count: typeof value.configuration_count === "number" ? value.configuration_count : 0,
      artwork: artworkByKind[scalar(value.kind)],
    }));
  const provider = apps.find((value) =>
    page.connectedAppId ? value.id === page.connectedAppId : value.kind === page.selectedProvider,
  );
  const configurations = items.filter((item) => item.connected_app_id === provider?.id);
  const search = page.query[provider ? "q" : "provider_search"] ?? "";
  const providerRows = apps.filter(
    (value) =>
      value.name.toLocaleLowerCase().includes(search.toLocaleLowerCase()) ||
      value.id.includes(search.toLocaleLowerCase()),
  );
  return (
    <section aria-label={msg("connectedAppProviders")} className="space-y-5">
      <form
        method="get"
        action={page.path}
        onSubmit={() => clearTimeout(searchTimer.current)}
        className="flex flex-wrap items-end gap-3"
        role="search"
        aria-label={provider ? msg("configurationSearchForm") : msg("providerSearchForm")}
      >
        <Field className="min-w-0 flex-1">
          <FieldLabel htmlFor="catalog-search">
            {provider ? msg("searchOauthConfigurations") : msg("searchConnectedApps")}
          </FieldLabel>
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-3 top-3 size-4 text-muted-foreground"
              aria-hidden="true"
            />
            <Input
              className="pl-9"
              id="catalog-search"
              type="search"
              name={provider ? "q" : "provider_search"}
              defaultValue={search}
              maxLength={128}
              placeholder={
                provider ? msg("searchByConfigurationNameOrKey") : msg("searchByProviderName")
              }
              onChange={(event) => {
                clearTimeout(searchTimer.current);
                const form = event.currentTarget.form;
                searchTimer.current = setTimeout(() => form?.requestSubmit(), 400);
              }}
            />
          </div>
        </Field>
        <Button type="submit" variant="outline">
          {msg("search")}
        </Button>
        {search && (
          <Button asChild variant="ghost">
            <a href={page.path}>{msg("resetSearch")}</a>
          </Button>
        )}
      </form>
      {search && (
        <p className="text-sm text-muted-foreground" role="status">
          {msg("searchActive")}
          <span className="font-medium text-foreground">{search}</span>
        </p>
      )}
      {!provider && (
        <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-muted-foreground">
          <p>{msg("chooseProviderToManageItsOauthConfigurations")}</p>
          {canCreate && (
            <Button asChild variant="ghost" size="sm">
              <a href={create("oauth2")}>
                <Plus aria-hidden="true" />
                {msg("customOauthService")}
              </a>
            </Button>
          )}
        </div>
      )}
      {!provider && (
        <div
          className="overflow-hidden rounded-xl border bg-card divide-y"
          role="group"
          aria-label={msg("chooseProvider")}
        >
          {providerRows.map(({ id, name, artwork }) => {
            return (
              <article
                key={id}
                className="flex min-w-0 flex-wrap items-center justify-between gap-4 p-5"
              >
                <div className="flex items-center gap-3">
                  <span className="flex size-10 shrink-0 items-center justify-center rounded-lg border bg-background">
                    {artwork ? (
                      <img
                        width="26"
                        height="26"
                        alt=""
                        src={`${page.path.split("/admin/")[0]}/providers/${artwork}.svg`}
                      />
                    ) : (
                      <Plug aria-hidden="true" />
                    )}
                  </span>
                  <h2 className="text-base font-semibold">{name}</h2>
                </div>
                <Button asChild variant="outline" size="sm" className="justify-between">
                  <a
                    href={`${catalogPath}/apps/${id}`}
                    aria-label={msg("viewProviderConfigurations", { v0: name })}
                  >
                    {msg("viewConfigurations")}
                    <ArrowUpRight aria-hidden="true" />
                  </a>
                </Button>
              </article>
            );
          })}
          {!providerRows.length && (
            <p className="p-6 text-sm text-muted-foreground">{msg("noConnectedAppsMatchSearch")}</p>
          )}
        </div>
      )}
      {provider && (
        <>
          <a className="inline-flex text-sm text-primary hover:underline" href={catalogPath}>
            {msg("allConnectedApps")}
          </a>
          <section
            id="provider-configurations"
            aria-label={msg("configurationCount", { v0: provider.name })}
            className="overflow-hidden rounded-xl border bg-card"
          >
            <div className="flex flex-wrap items-center justify-between gap-3 border-b p-5">
              <div>
                <h2 className="text-base font-semibold">
                  {provider.name}
                  {msg("oauthConfigurations")}
                </h2>
                <p className="mt-1 text-xs text-muted-foreground">
                  {msg("savedConfigurationsOnPage", {
                    total: number(provider.count),
                    shown: number(configurations.length),
                  })}
                </p>
                <p className="mt-1 text-sm text-muted-foreground">
                  {msg("separateOauthCredentialsForEachEnvironmentOrIntegration")}
                </p>
              </div>
              {canCreate && (
                <Button asChild size="sm">
                  <a href={create(provider.kind)}>
                    <Plus aria-hidden="true" />
                    {msg("addConfiguration")}
                  </a>
                </Button>
              )}
            </div>
            {!configurations.length && (
              <p className="p-6 text-sm text-muted-foreground">
                {search
                  ? msg("noConfigurationsMatchSearch")
                  : msg("noConfigurationYetAddOauthCredentialsToMake")}
              </p>
            )}
            <ul className="divide-y">
              {configurations.map((configuration) => {
                const id = scalar(configuration.id);
                const associated =
                  page.integrations?.agents.filter((agent) =>
                    agent.services.some((service) => service.id === id),
                  ) ?? [];
                return (
                  <li key={id} className="p-5">
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="min-w-0">
                        <h3 className="font-semibold">
                          {scalar(configuration.name) || provider.name}
                        </h3>
                        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                          <span>{msg("configurationKey")}</span>
                          <CopyValue value={id} label={msg("inlineConfigurationKey")} />
                        </div>
                      </div>
                      <div className="flex items-center gap-3">
                        <span
                          className={`rounded-full border px-2 py-0.5 text-xs ${configuration.enabled ? "border-primary/20 bg-primary/5 text-primary" : "text-muted-foreground"}`}
                        >
                          {configuration.enabled ? msg("enabled") : msg("disabled")}
                        </span>
                        <Button asChild variant="outline" size="sm">
                          <a href={`${catalogPath}/${id}`}>
                            {msg("viewConfiguration")}
                            <ArrowUpRight aria-hidden="true" />
                          </a>
                        </Button>
                      </div>
                    </div>
                    <div className="mt-4 rounded-lg bg-muted/30 px-4 py-3">
                      {page.integrations?.state !== "available" ? (
                        <p className="text-sm text-muted-foreground">
                          {page.integrations?.state === "forbidden"
                            ? msg("youNeedAgentReadPermissionToViewAssociations")
                            : msg("applicationAssociationsAreUnavailable")}
                        </p>
                      ) : !associated.length ? (
                        <p className="text-sm text-muted-foreground">
                          {msg("notAssignedToApplication")}
                        </p>
                      ) : (
                        <ul className="space-y-3">
                          {associated.map((agent) => {
                            const binding = agent.services.find((service) => service.id === id)!;
                            return (
                              <li key={agent.id} className="grid gap-3 md:grid-cols-2">
                                <div>
                                  <a
                                    className="text-sm font-medium text-primary hover:underline"
                                    href={`${page.path.split("/connectors")[0]}/clients/${agent.clientId}`}
                                  >
                                    {agent.name} ↗
                                  </a>
                                  <p className="mt-1 text-xs text-muted-foreground">
                                    {binding.enabled ? msg("allowed") : msg("disabled")}{" "}
                                    {msg("inlineApprovalLabel")}{" "}
                                    {binding.seconds % 60 === 0
                                      ? msg("shortDurationMinutes", { v0: binding.seconds / 60 })
                                      : msg("shortDurationSeconds", { v0: binding.seconds })}
                                  </p>
                                </div>
                                <ul className="flex flex-wrap content-start gap-1.5">
                                  {binding.scopes.map((scope) => (
                                    <li
                                      key={scope}
                                      className="max-w-full break-words rounded-md border bg-background px-2 py-1 text-xs"
                                      title={scope}
                                    >
                                      {permissionName(scope)}
                                    </li>
                                  ))}
                                </ul>
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          </section>
        </>
      )}
      {!!next && (
        <Button asChild variant="outline">
          <a
            href={`${page.path}?${new URLSearchParams({ ...(search ? { q: search } : {}), cursor: next })}`}
          >
            {msg("nextPage")}
          </a>
        </Button>
      )}
      {provider && page.query.cursor && (
        <Button asChild variant="ghost">
          <a href={`${page.path}${search ? "?" + new URLSearchParams({ q: search }) : ""}`}>
            {msg("firstPage")}
          </a>
        </Button>
      )}
    </section>
  );
}
