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
      ? `Account ending ${subject.slice(-4)}`
      : "Connected account";
}
function recordedCount(value: Json | undefined) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0
    ? value.toLocaleString("en")
    : "Unavailable";
}

function permissionLabel(connection: Connection, index: number) {
  const scopes = connectionScopes(connection);
  const labels: string[] = [];
  if (scopes.includes("https://www.googleapis.com/auth/calendar.freebusy"))
    labels.push("Calendar availability");
  if (scopes.includes("https://www.googleapis.com/auth/calendar.readonly"))
    labels.push("Calendar events");
  if (scopes.includes("https://www.googleapis.com/auth/gmail.readonly")) labels.push("Read email");
  if (scopes.includes("https://www.googleapis.com/auth/gmail.compose"))
    labels.push("Create email drafts");
  if (scopes.includes("https://www.googleapis.com/auth/gmail.send")) labels.push("Send email");
  if (!labels.length && scopes.some((scope) => ["id", "profile", "email"].includes(scope)))
    labels.push("Account profile");
  return labels.length
    ? labels.join(" and ")
    : scopes.every((scope) => scope === "openid")
      ? "Confirm account identity"
      : `Additional permissions ${index + 1}`;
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
        name: text(connection.name, "Unavailable service"),
      });
    }
  }
  return (
    <section className="connection-services" aria-label="Available services">
      <div className="connection-services-intro">
        <h2>Your services</h2>
        <p>Connect an account, then choose which applications can use it.</p>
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
                          ? "Connection needs attention"
                          : accounts.length === 1
                            ? "Account connected"
                            : `${accounts.length} accounts connected`}
                      </>
                    ) : (
                      "Not connected"
                    )}
                  </p>
                </div>
                {!owned.length && available && (
                  <form method="post" action={`${base}/connections/${connector.id}/start`}>
                    <input type="hidden" name="_csrf" value={csrf} />
                    <Button size="sm" aria-label={`Connect ${connector.name}`}>
                      <Plus size={14} /> Connect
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
                    <Button size="sm" variant="outline" aria-label={`Reconnect ${label}`}>
                      <RefreshCw size={13} /> Reconnect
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
                        Last connected:{" "}
                        {typeof connection.last_connected_at_seconds === "number" ? (
                          <time
                            dateTime={new Date(
                              connection.last_connected_at_seconds * 1000,
                            ).toISOString()}
                          >
                            {new Date(connection.last_connected_at_seconds * 1000).toLocaleString(
                              "en",
                              { timeZone: "UTC", timeZoneName: "short" },
                            )}
                          </time>
                        ) : (
                          "Unavailable"
                        )}
                      </p>
                      <dl className="connection-activity-counts">
                        <div>
                          <dt>Provider tokens obtained</dt>
                          <dd>{recordedCount(connection.provider_tokens_obtained)}</dd>
                        </div>
                        <div>
                          <dt>Access supplied to apps</dt>
                          <dd>{recordedCount(connection.access_deliveries)}</dd>
                        </div>
                      </dl>
                      <p className="connection-service-muted">
                        Recorded successful activity. Repeated access deliveries can use the same
                        token.
                      </p>
                    </div>
                    {!text(connection.account_email) &&
                      connection.account_label_supported === true && (
                        <p className="connection-service-muted text-xs">
                          Account email is unavailable.
                        </p>
                      )}
                    {
                      <div className="connection-permissions" aria-label="Account permission sets">
                        <p className="connection-service-muted">Permissions</p>
                        {displayedPermissions.map((item, index) => (
                          <div className="connection-permission-row" key={text(item.id)}>
                            <span>
                              {permissionLabel(item, index)}
                              {item.status !== "ready" && (
                                <span className="connection-service-muted"> · Needs attention</span>
                              )}
                            </span>
                          </div>
                        ))}
                      </div>
                    }
                    <details className="connection-account-details">
                      <summary>
                        Manage account <ChevronDown size={13} aria-hidden="true" />
                      </summary>
                      <div className="connection-account-settings">
                        <dl>
                          <dt>Provider account ID</dt>
                          <dd>
                            <CopyValue
                              value={text(connection.account_subject, "Unavailable")}
                              label="provider account ID"
                            />
                          </dd>
                        </dl>
                        {permissions.map((item, index) => (
                          <div key={text(item.id)}>
                            {multiple && <p>{permissionLabel(item, index)}</p>}
                            <p className="connection-service-muted">Status: {text(item.status)}</p>
                            <ul aria-label="Provider-granted permissions">
                              {connectionScopes(item).map((scope) => (
                                <li key={scope}>
                                  <CopyValue value={scope} label="provider permission" />
                                </li>
                              ))}
                            </ul>
                            <a href={`${base}/account/connections/${text(item.id)}`}>
                              {multiple
                                ? `${permissionLabel(item, index)}: permissions and disconnect`
                                : "Permissions and disconnect"}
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
                  <Button size="sm" variant="ghost" aria-label={`Connect ${connector.name}`}>
                    <Plus size={13} /> Connect another account
                  </Button>
                </form>
              )}
            </article>
          );
        })}
      </div>
      {!services.length && (
        <p className="connection-service-note">
          No services are available yet. Ask your administrator to enable a connected app.
        </p>
      )}
      <p className="connection-service-note">
        Auth360 securely saves the ability to renew these connections until you disconnect or the
        service ends access. Connections remain saved after an application's approval expires. Each
        application needs your current approval to obtain access.
      </p>
      {nextHref && (
        <a className="console-button" href={nextHref}>
          More accounts
        </a>
      )}
    </section>
  );
}
