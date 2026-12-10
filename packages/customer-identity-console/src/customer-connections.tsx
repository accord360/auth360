import { msg, number } from "@auth360/ui-localization";
import { ViewerInstant } from "@auth360/ui-localization/instant";
import { AlertCircle, CheckCircle2, ChevronDown, Plug, Plus, RefreshCw } from "lucide-react";
import { Button, CopyValue } from "@auth360/identity-core-ui";
import type { Json } from "./models";

type Connection = Record<string, Json>;
type Connector = { id: string; name: string };

function text(value: Json | undefined, fallback = "") {
  return typeof value === "string" ? value : fallback;
}
function connectionScopes(connection: Connection): string[] {
  return Array.isArray(connection.scopes)
    ? connection.scopes.filter((scope): scope is string => typeof scope === "string")
    : [];
}
function accountLabel(connection: Connection) {
  const email = text(connection.account_email);
  if (email) return email;
  const subject = text(connection.account_subject);
  return subject.includes("@")
    ? subject
    : subject
      ? msg("accountEndingDigits", { v0: subject.slice(-4) })
      : msg("connectedAccount");
}
function recordedCount(value: Json | undefined) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0
    ? number(value)
    : msg("unavailable");
}

function permissionLabel(connection: Connection, index: number) {
  const scopes = connectionScopes(connection);
  const labels: string[] = [];
  if (scopes.includes("https://www.googleapis.com/auth/calendar.freebusy"))
    labels.push(msg("calendarAvailability"));
  if (scopes.includes("https://www.googleapis.com/auth/calendar.readonly"))
    labels.push(msg("calendarEvents"));
  if (scopes.includes("https://www.googleapis.com/auth/gmail.readonly"))
    labels.push(msg("readEmail"));
  if (scopes.includes("https://www.googleapis.com/auth/gmail.compose"))
    labels.push(msg("createEmailDrafts"));
  if (scopes.includes("https://www.googleapis.com/auth/gmail.send")) labels.push(msg("sendEmail"));
  if (!labels.length && scopes.some((scope) => ["id", "profile", "email"].includes(scope)))
    labels.push(msg("accountProfile"));
  return labels.length
    ? labels.join(" and ")
    : scopes.every((scope) => scope === "openid")
      ? msg("confirmAccountIdentity")
      : msg("additionalPermissionsCount", { v0: index + 1 });
}

function accountGroups(connections: Connection[]) {
  const groups = new Map<string, Connection[]>();
  for (const connection of connections) {
    const subject = connection.account_subject;
    // Opaque subjects match exactly, only inside their connector. Unknown
    // subjects stay separate rather than guessing from a label or ID suffix.
    const key =
      typeof subject === "string" && subject
        ? `subject:${subject}`
        : `connection:${text(connection.id)}`;
    const group = groups.get(key);
    if (group) group.push(connection);
    else groups.set(key, [connection]);
  }
  return [...groups.values()];
}

/** Native, customer-owned actions; account identifiers stay in expandable details. */
export function CustomerConnections({
  base,
  csrf,
  connectors,
  connections,
  nextHref,
}: {
  base: string;
  csrf: string;
  connectors: Connector[];
  connections: Connection[];
  nextHref?: string;
}) {
  const services = [...connectors];
  for (const connection of connections) {
    if (
      typeof connection.connector_id === "string" &&
      !services.some((service) => service.id === connection.connector_id)
    ) {
      services.push({
        id: connection.connector_id,
        name: text(connection.name, msg("unavailableService")),
      });
    }
  }
  return (
    <section className="connection-services" aria-label={msg("availableServices")}>
      <div className="connection-services-intro">
        <h2>{msg("yourServices")}</h2>
        <p>{msg("connectAccountThenChooseWhichApplicationsCanUse")}</p>
      </div>
      <div className="connection-service-list">
        {services.map((connector) => {
          const owned = connections.filter(
            (item) => item.connector_id === connector.id && typeof item.id === "string",
          );
          const accounts = accountGroups(owned);
          const available = connectors.some((item) => item.id === connector.id);
          const ready =
            accounts.length > 0 &&
            accounts.every((group) => group.some((item) => item.status === "ready"));
          return (
            <article className="connection-service" key={connector.id}>
              <div className="connection-service-heading">
                <span className="connection-service-icon">
                  <Plug size={20} aria-hidden="true" />
                </span>
                <div className="connection-service-name">
                  <h3>{connector.name}</h3>
                  <p className={ready ? "connection-service-status" : "connection-service-muted"}>
                    {owned.length ? (
                      <>
                        {ready ? (
                          <CheckCircle2 size={13} aria-hidden="true" />
                        ) : (
                          <AlertCircle size={13} aria-hidden="true" />
                        )}{" "}
                        {!ready
                          ? msg("connectionNeedsAttention")
                          : accounts.length === 1
                            ? msg("accountConnected")
                            : msg("connectedAccountCount", { v0: accounts.length })}
                      </>
                    ) : (
                      msg("notConnected")
                    )}
                  </p>
                </div>
                {!owned.length && available && (
                  <form method="post" action={`${base}/connections/${connector.id}/start`}>
                    <input type="hidden" name="_csrf" value={csrf} />
                    <Button
                      size="sm"
                      aria-label={msg("connectNamedProvider", { v0: connector.name })}
                    >
                      <Plus size={14} />
                      {msg("inlineConnect")}
                    </Button>
                  </form>
                )}
              </div>
              {accounts.map((permissions) => {
                const connection = [...permissions].sort(
                  (a, b) =>
                    Number(b.status === "ready") - Number(a.status === "ready") ||
                    connectionScopes(b).length - connectionScopes(a).length,
                )[0];
                const renewable = permissions.find((item) =>
                  ["ready", "reconnect_required", "disconnected"].includes(text(item.status)),
                );
                const combined = connectionScopes(connection);
                const displayedPermissions = permissions.every((item) =>
                  connectionScopes(item).every((scope) => combined.includes(scope)),
                )
                  ? [connection]
                  : permissions.filter(
                      (item) => item.status !== "disconnected" || connection.status !== "ready",
                    );
                const multiple = permissions.length > 1;
                const reconnect = (item: Connection, label = "account") => (
                  <form method="post" action={`${base}/connections/${connector.id}/start`}>
                    <input type="hidden" name="_csrf" value={csrf} />
                    <input type="hidden" name="reconnect_account_id" value={text(item.id)} />
                    <Button
                      size="sm"
                      variant="outline"
                      aria-label={msg("reconnectNamedProvider", { v0: label })}
                    >
                      <RefreshCw size={13} />
                      {msg("inlineReconnect")}
                    </Button>
                  </form>
                );
                return (
                  <div className="connection-account" key={text(connection.id)}>
                    <div className="connection-account-row">
                      <span className="connection-account-label">{accountLabel(connection)}</span>
                      {available && renewable && reconnect(renewable)}
                    </div>
                    <div className="connection-activity">
                      <p>
                        {msg("lastConnected")}{" "}
                        {typeof connection.last_connected_at_seconds === "number" ? (
                          <ViewerInstant value={connection.last_connected_at_seconds} />
                        ) : (
                          msg("unavailable")
                        )}
                      </p>
                      <dl className="connection-activity-counts">
                        <div>
                          <dt>{msg("providerTokensObtained")}</dt>
                          <dd>{recordedCount(connection.provider_tokens_obtained)}</dd>
                        </div>
                        <div>
                          <dt>{msg("accessSuppliedToApps")}</dt>
                          <dd>{recordedCount(connection.access_deliveries)}</dd>
                        </div>
                      </dl>
                      <p className="connection-service-muted">
                        {msg("recordedSuccessfulActivityRepeatedAccessDeliveriesCanUse")}
                      </p>
                    </div>
                    {!text(connection.account_email) &&
                      connection.account_label_supported === true && (
                        <p className="connection-service-muted text-xs">
                          {msg("accountEmailIsUnavailable")}
                        </p>
                      )}
                    {
                      <div
                        className="connection-permissions"
                        aria-label={msg("accountPermissionSets")}
                      >
                        <p className="connection-service-muted">{msg("permissions")}</p>
                        {displayedPermissions.map((item, index) => (
                          <div className="connection-permission-row" key={text(item.id)}>
                            <span>
                              {permissionLabel(item, index)}
                              {item.status !== "ready" && (
                                <span className="connection-service-muted">
                                  {msg("needsAttention")}
                                </span>
                              )}
                            </span>
                          </div>
                        ))}
                      </div>
                    }
                    <details className="connection-account-details">
                      <summary>
                        {msg("manageAccount")}
                        <ChevronDown size={13} aria-hidden="true" />
                      </summary>
                      <div className="connection-account-settings">
                        <dl>
                          <dt>{msg("providerAccountId")}</dt>
                          <dd>
                            <CopyValue
                              value={text(connection.account_subject, "Unavailable")}
                              label={msg("inlineProviderAccountId")}
                            />
                          </dd>
                        </dl>
                        {permissions.map((item, index) => (
                          <div key={text(item.id)}>
                            {multiple && <p>{permissionLabel(item, index)}</p>}
                            <p className="connection-service-muted">
                              {msg("inlineStatus")}
                              {text(item.status)}
                            </p>
                            <ul aria-label={msg("providerGrantedPermissions")}>
                              {connectionScopes(item).map((scope) => (
                                <li key={scope}>
                                  <CopyValue value={scope} label={msg("providerPermission")} />
                                </li>
                              ))}
                            </ul>
                            <a href={`${base}/account/connections/${text(item.id)}`}>
                              {multiple
                                ? msg("providerPermissionsAndDisconnect", {
                                    v0: permissionLabel(item, index),
                                  })
                                : msg("permissionsAndDisconnect")}
                            </a>
                          </div>
                        ))}
                      </div>
                    </details>
                  </div>
                );
              })}
              {!!owned.length && available && (
                <form
                  className="connection-add-account"
                  method="post"
                  action={`${base}/connections/${connector.id}/start`}
                >
                  <input type="hidden" name="_csrf" value={csrf} />
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={msg("connectNamedProvider", { v0: connector.name })}
                  >
                    <Plus size={13} />
                    {msg("connectAnotherAccount")}
                  </Button>
                </form>
              )}
            </article>
          );
        })}
      </div>
      {!services.length && (
        <p className="connection-service-note">
          {msg("noServicesAreAvailableYetAskYourAdministrator")}
        </p>
      )}
      <p className="connection-service-note">{msg("auth360SecurelySavesAbilityToRenewThese")}</p>
      {nextHref && (
        <a className="console-button" href={nextHref}>
          {msg("moreAccounts")}
        </a>
      )}
    </section>
  );
}
