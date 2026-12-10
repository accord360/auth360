import { msg, messageRef, localized } from "@auth360/ui-localization";
import { ViewerInstant } from "@auth360/ui-localization/instant";
import type { components } from "@auth360/customer-identity-api-client";
import { Button, Field, FieldLabel } from "@auth360/identity-core-ui";
import { consentDuration, permissionLabel } from "./consent";
import type { Page } from "@auth360/customer-identity-console";
import { publicPath } from "../../lib/base-path";

import { useSyncExternalStore } from "react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@auth360/identity-core-ui/components/select";

const subscribe = () => () => {};
const clientSnapshot = () => true;
const serverSnapshot = () => false;

/** Enhance safe dashboard filters only; native GET controls remain available without JavaScript. */
function HistoryFilter({
  id,
  name,
  label,
  all,
  value,
  options,
  path,
  query,
}: {
  id: string;
  name: string;
  label: string;
  all: string;
  value: string;
  options: [string, string][];
  path: string;
  query: URLSearchParams;
}) {
  const enhanced = useSyncExternalStore(subscribe, clientSnapshot, serverSnapshot);
  return (
    <Field data-active={!!value}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {enhanced ? (
        <Select
          value={value || "__all__"}
          onValueChange={(selected) => {
            const next = new URLSearchParams(query);
            next.delete("cursor");
            if (selected === "__all__") next.delete(name);
            else next.set(name, selected);
            window.location.assign(`${path}${next.size ? `?${next}` : ""}`);
          }}
        >
          <SelectTrigger id={id} className="w-full min-w-0">
            <SelectValue />
          </SelectTrigger>
          <SelectContent position="popper" align="start">
            <SelectItem value="__all__">{all}</SelectItem>
            {options.map(([key, text]) => (
              <SelectItem key={key} value={key}>
                {text}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      ) : (
        <select
          id={id}
          name={name}
          defaultValue={value}
          className="rounded border bg-background p-2"
        >
          <option value="">{all}</option>
          {options.map(([key, text]) => (
            <option key={key} value={key}>
              {text}
            </option>
          ))}
        </select>
      )}
    </Field>
  );
}

type Event = components["schemas"]["DelegationEvent"];
const outcomes = localized({
  consented: messageRef("accessApproved"),
  denied: messageRef("accessDeclined"),
  revoked: messageRef("accessRevoked"),
  credential_delivered: messageRef("accessSuppliedToApplication"),
  duration_configured: messageRef("approvalDurationConfigured"),
  rejected: messageRef("requestRejected"),
});
function date(value: number) {
  return <ViewerInstant value={value} />;
}

export function AccessHistory({
  items,
  next,
  query,
  back,
  administrator,
  path,
  filterOptions = items,
}: {
  items: Event[];
  next: string | null;
  query: URLSearchParams;
  back: string;
  administrator: boolean;
  path: string;
  filterOptions?: Event[];
}) {
  const applications = new Map(
    filterOptions
      .filter((e) => e.client_id)
      .map((e) => [e.client_id!, e.application ?? msg("registeredApplication")]),
  );
  const services = new Map(
    filterOptions
      .filter((e) => e.connector_id)
      .map((e) => [e.connector_id!, e.service ?? msg("connectedService")]),
  );
  for (const [key, values] of [
    ["client_id", applications],
    ["connector_id", services],
  ] as const) {
    const selected = query.get(key);
    if (selected && !values.has(selected))
      values.set(
        selected,
        key === "client_id" ? msg("selectedApplication") : msg("selectedService"),
      );
  }
  const nextQuery = new URLSearchParams(query);
  if (next) nextQuery.set("cursor", next);
  const active = [
    {
      key: "client_id",
      label: msg("application"),
      value: applications.get(query.get("client_id") ?? ""),
    },
    {
      key: "connector_id",
      label: msg("service"),
      value: services.get(query.get("connector_id") ?? ""),
    },
    {
      key: "outcome",
      label: msg("activity"),
      value: outcomes[query.get("outcome") as keyof typeof outcomes],
    },
  ].filter((filter) => query.get(filter.key));
  return (
    <>
      <a href={back} className="text-sm text-primary underline">
        {msg("inlineBackTo")}
        {administrator ? msg("directoryAudit") : msg("agentAccess")}
      </a>
      <p className="mt-4 text-sm leading-6 text-muted-foreground">
        {administrator
          ? msg("delegationActivityInDirectory")
          : msg("approvalsAndAccessSuppliedForYourConnectedAccounts")}{" "}
        {msg("theseRecordsDescribeAuth360AuthorizationNotActions")}
      </p>
      <form method="get" action={path} className="mt-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <HistoryFilter
          id="history-app"
          name="client_id"
          label={msg("application")}
          all="All applications"
          value={query.get("client_id") ?? ""}
          options={[...applications]}
          path={path}
          query={query}
        />
        <HistoryFilter
          id="history-service"
          name="connector_id"
          label={msg("service")}
          all="All services"
          value={query.get("connector_id") ?? ""}
          options={[...services]}
          path={path}
          query={query}
        />
        <HistoryFilter
          id="history-outcome"
          name="outcome"
          label={msg("activity")}
          all="All activity"
          value={query.get("outcome") ?? ""}
          options={Object.entries(outcomes)}
          path={path}
          query={query}
        />
        <Button asChild variant="outline" className="self-end">
          <a href={path}>{msg("resetFilters")}</a>
        </Button>
        <noscript>
          <Button type="submit" variant="outline">
            {msg("applyFilters")}
          </Button>
        </noscript>
      </form>
      <div className="my-4 flex flex-wrap items-center gap-2 text-xs">
        <span className="text-muted-foreground" role="status">
          {active.length
            ? msg("activeItemCount", {
                v0: active.length,
                v1: active.length === 1 ? "filter" : "filters",
              })
            : msg("showingAllActivity")}
        </span>
        <ul aria-label={msg("activeFilters")} className="flex flex-wrap gap-2">
          {active.map((filter) => {
            const remaining = new URLSearchParams(query);
            remaining.delete(filter.key);
            remaining.delete("cursor");
            return (
              <li key={filter.key}>
                <a
                  className="inline-flex gap-2 rounded-full border border-primary/30 bg-primary/10 px-3 py-1 text-primary"
                  href={`${path}?${remaining}`}
                  aria-label={msg("removeNamedFilter", { v0: filter.label.toLowerCase() })}
                >
                  {filter.value ?? filter.label}
                  <span aria-hidden="true">×</span>
                </a>
              </li>
            );
          })}
        </ul>
      </div>
      <ol className="divide-y rounded-xl border" aria-label={msg("delegationAuditEvents")}>
        {!items.length && (
          <li className="p-5 text-sm text-muted-foreground">{msg("noMatchingAccessEvents")}</li>
        )}
        {items.map((event) => (
          <li key={event.id} className="grid gap-4 p-5 sm:grid-cols-[1fr_auto]">
            <div className="min-w-0">
              <p className="font-semibold">
                {outcomes[event.action.split(".")[1] as keyof typeof outcomes] ??
                  msg("delegationActivity")}
              </p>
              <p className="mt-1 break-words text-sm">
                {event.application ?? msg("registeredApplication")}
                {event.service ? ` · ${event.service}` : ""}
              </p>
              {event.account_email && (
                <p className="mt-1 break-all text-sm text-muted-foreground">
                  {event.account_email}
                </p>
              )}
              <p className="mt-1 text-xs text-muted-foreground">
                {administrator
                  ? msg("activityAttribution", { v0: event.actor_name, v1: event.actor_kind })
                  : msg("yourAccount")}
              </p>
              {!!event.scopes.length && (
                <p className="mt-2 break-words text-sm">
                  {msg("inlinePermissions")}
                  {event.scopes.map(permissionLabel).join(", ")}
                </p>
              )}
              {event.authorization_duration_seconds != null && (
                <p className="mt-2 text-sm">
                  {msg("configuredApproval")}
                  {consentDuration(event.authorization_duration_seconds)}
                </p>
              )}
              {event.expires_at_seconds != null && (
                <p className="mt-1 text-xs">
                  {msg("approvalDeadline")}
                  {date(event.expires_at_seconds)}
                  {msg("isNotProviderTokenCutoff")}
                </p>
              )}
              <details className="mt-3 text-xs">
                <summary className="cursor-pointer text-primary">
                  {msg("permissionsAndAuditReferences")}
                </summary>
                <ul className="mt-2 space-y-1">
                  {event.scopes.map((scope) => (
                    <li className="break-all" key={scope}>
                      {scope}
                    </li>
                  ))}
                </ul>
                <dl className="mt-3 grid gap-1 break-all">
                  <dt>{msg("eventReference")}</dt>
                  <dd>{event.id}</dd>
                  {event.actor_id && (
                    <>
                      <dt>{msg("actorReference")}</dt>
                      <dd>{event.actor_id}</dd>
                    </>
                  )}
                  {event.connection_generation != null && (
                    <>
                      <dt>{msg("connectionGeneration")}</dt>
                      <dd>{event.connection_generation}</dd>
                    </>
                  )}
                </dl>
              </details>
            </div>
            <ViewerInstant value={event.occurred_at_seconds} />
          </li>
        ))}
      </ol>
      {next && (
        <a className="mt-5 inline-block rounded-lg border px-4 py-2" href={`?${nextQuery}`}>
          {msg("olderEvents")}
        </a>
      )}
      {query.has("cursor") && (
        <a className="ml-4 mt-5 inline-block text-sm underline" href="?">
          {msg("latestHistory")}
        </a>
      )}
    </>
  );
}

/** Safe audit projections render inside the existing hydrated dashboard shell. */
export function accessHistoryContent(page: Page) {
  if (!["delegation_history", "delegation_audit_history"].includes(page.operationId))
    return undefined;
  const data = page.data as unknown as components["schemas"]["DelegationHistory"] & {
    filter_options?: Event[];
  };
  return (
    <AccessHistory
      items={data.items}
      next={data.next_cursor ?? null}
      query={new URLSearchParams(page.query)}
      filterOptions={data.filter_options}
      administrator={page.admin}
      path={publicPath(page.path)}
      back={publicPath(
        page.admin
          ? `/admin/identity-directories/${page.directory}/audit-events`
          : `/identity-directories/${page.directory}/account/agent-grants`,
      )}
    />
  );
}
