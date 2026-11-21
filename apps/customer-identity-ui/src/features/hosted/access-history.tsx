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
const outcomes = {
  consented: "Access approved",
  denied: "Access declined",
  revoked: "Access revoked",
  credential_delivered: "Access supplied to application",
  duration_configured: "Approval duration configured",
  rejected: "Request rejected",
};
function date(value: number) {
  return new Date(value * 1000).toLocaleString("en", { timeZone: "UTC", timeZoneName: "short" });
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
      .map((e) => [e.client_id!, e.application ?? "Registered application"]),
  );
  const services = new Map(
    filterOptions
      .filter((e) => e.connector_id)
      .map((e) => [e.connector_id!, e.service ?? "Connected service"]),
  );
  for (const [key, values] of [
    ["client_id", applications],
    ["connector_id", services],
  ] as const) {
    const selected = query.get(key);
    if (selected && !values.has(selected))
      values.set(selected, key === "client_id" ? "Selected application" : "Selected service");
  }
  const nextQuery = new URLSearchParams(query);
  if (next) nextQuery.set("cursor", next);
  const active = [
    {
      key: "client_id",
      label: "Application",
      value: applications.get(query.get("client_id") ?? ""),
    },
    { key: "connector_id", label: "Service", value: services.get(query.get("connector_id") ?? "") },
    {
      key: "outcome",
      label: "Activity",
      value: outcomes[query.get("outcome") as keyof typeof outcomes],
    },
  ].filter((filter) => query.get(filter.key));
  return (
    <>
      <a href={back} className="text-sm text-primary underline">
        Back to {administrator ? "directory audit" : "Agent access"}
      </a>
      <p className="mt-4 text-sm leading-6 text-muted-foreground">
        {administrator
          ? "Delegation activity in this directory."
          : "Approvals and access supplied for your connected accounts."}{" "}
        These records describe Auth360 authorization, not actions performed at the external service.
      </p>
      <form method="get" action={path} className="mt-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <HistoryFilter
          id="history-app"
          name="client_id"
          label="Application"
          all="All applications"
          value={query.get("client_id") ?? ""}
          options={[...applications]}
          path={path}
          query={query}
        />
        <HistoryFilter
          id="history-service"
          name="connector_id"
          label="Service"
          all="All services"
          value={query.get("connector_id") ?? ""}
          options={[...services]}
          path={path}
          query={query}
        />
        <HistoryFilter
          id="history-outcome"
          name="outcome"
          label="Activity"
          all="All activity"
          value={query.get("outcome") ?? ""}
          options={Object.entries(outcomes)}
          path={path}
          query={query}
        />
        <Button asChild variant="outline" className="self-end">
          <a href={path}>Reset filters</a>
        </Button>
        <noscript>
          <Button type="submit" variant="outline">
            Apply filters
          </Button>
        </noscript>
      </form>
      <div className="my-4 flex flex-wrap items-center gap-2 text-xs">
        <span className="text-muted-foreground" role="status">
          {active.length
            ? `${active.length} active ${active.length === 1 ? "filter" : "filters"}`
            : "Showing all activity"}
        </span>
        <ul aria-label="Active filters" className="flex flex-wrap gap-2">
          {active.map((filter) => {
            const remaining = new URLSearchParams(query);
            remaining.delete(filter.key);
            remaining.delete("cursor");
            return (
              <li key={filter.key}>
                <a
                  className="inline-flex gap-2 rounded-full border border-primary/30 bg-primary/10 px-3 py-1 text-primary"
                  href={`${path}?${remaining}`}
                  aria-label={`Remove ${filter.label.toLowerCase()} filter`}
                >
                  {filter.value ?? filter.label}
                  <span aria-hidden="true">×</span>
                </a>
              </li>
            );
          })}
        </ul>
      </div>
      <ol className="divide-y rounded-xl border" aria-label="Delegation audit events">
        {!items.length && (
          <li className="p-5 text-sm text-muted-foreground">No matching access events.</li>
        )}
        {items.map((event) => (
          <li key={event.id} className="grid gap-4 p-5 sm:grid-cols-[1fr_auto]">
            <div className="min-w-0">
              <p className="font-semibold">
                {outcomes[event.action.split(".")[1] as keyof typeof outcomes] ??
                  "Delegation activity"}
              </p>
              <p className="mt-1 break-words text-sm">
                {event.application ?? "Registered application"}
                {event.service ? ` · ${event.service}` : ""}
              </p>
              {event.account_email && (
                <p className="mt-1 break-all text-sm text-muted-foreground">
                  {event.account_email}
                </p>
              )}
              <p className="mt-1 text-xs text-muted-foreground">
                {administrator ? `By ${event.actor_name} · ${event.actor_kind}` : "Your account"}
              </p>
              {!!event.scopes.length && (
                <p className="mt-2 break-words text-sm">
                  Permissions: {event.scopes.map(permissionLabel).join(", ")}
                </p>
              )}
              {event.authorization_duration_seconds != null && (
                <p className="mt-2 text-sm">
                  Configured approval: {consentDuration(event.authorization_duration_seconds)}
                </p>
              )}
              {event.expires_at_seconds != null && (
                <p className="mt-1 text-xs">
                  Approval deadline: {date(event.expires_at_seconds)}. This is not a provider token
                  cutoff.
                </p>
              )}
              <details className="mt-3 text-xs">
                <summary className="cursor-pointer text-primary">
                  Permissions and audit references
                </summary>
                <ul className="mt-2 space-y-1">
                  {event.scopes.map((scope) => (
                    <li className="break-all" key={scope}>
                      {scope}
                    </li>
                  ))}
                </ul>
                <dl className="mt-3 grid gap-1 break-all">
                  <dt>Event reference</dt>
                  <dd>{event.id}</dd>
                  {event.actor_id && (
                    <>
                      <dt>Actor reference</dt>
                      <dd>{event.actor_id}</dd>
                    </>
                  )}
                  {event.connection_generation != null && (
                    <>
                      <dt>Connection generation</dt>
                      <dd>{event.connection_generation}</dd>
                    </>
                  )}
                </dl>
              </details>
            </div>
            <time
              className="text-xs text-muted-foreground"
              dateTime={new Date(event.occurred_at_seconds * 1000).toISOString()}
            >
              {date(event.occurred_at_seconds)}
            </time>
          </li>
        ))}
      </ol>
      {next && (
        <a className="mt-5 inline-block rounded-lg border px-4 py-2" href={`?${nextQuery}`}>
          Older events
        </a>
      )}
      {query.has("cursor") && (
        <a className="ml-4 mt-5 inline-block text-sm underline" href="?">
          Latest history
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
