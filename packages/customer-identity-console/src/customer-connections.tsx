import { AlertCircle, CheckCircle2, ChevronDown, Plug, Plus, RefreshCw } from "lucide-react";
import { Button, CopyValue } from "@auth360/identity-core-ui";
import type { Json } from "./models";

type Connection = Record<string, Json>;
type Connector = { id: string; name: string };

function accountLabel(connection: Connection) {
  const subject = String(connection.account_subject ?? "");
  return subject.includes("@")
    ? subject
    : subject
      ? `Account ending ${subject.slice(-4)}`
      : "Connected account";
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
        name: String(connection.name ?? "Unavailable service"),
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
          const available = connectors.some((item) => item.id === connector.id);
          const ready = owned.length > 0 && owned.every((item) => item.status === "ready");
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
                          : owned.length === 1
                            ? "Account connected"
                            : `${owned.length} accounts connected`}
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
              {owned.map((connection) => (
                <div className="connection-account" key={String(connection.id)}>
                  <div className="connection-account-row">
                    <span className="connection-account-label">{accountLabel(connection)}</span>
                    {available && (
                      <form method="post" action={`${base}/connections/${connector.id}/start`}>
                        <input type="hidden" name="_csrf" value={csrf} />
                        <input type="hidden" name="reconnect_id" value={String(connection.id)} />
                        <Button size="sm" variant="outline" aria-label="Reconnect account">
                          <RefreshCw size={13} /> Reconnect
                        </Button>
                      </form>
                    )}
                  </div>
                  <details className="connection-account-details">
                    <summary>
                      Manage account <ChevronDown size={13} aria-hidden="true" />
                    </summary>
                    <div className="connection-account-settings">
                      <dl>
                        <dt>Provider account ID</dt>
                        <dd>
                          <CopyValue value={String(connection.account_subject ?? "Unavailable")} />
                        </dd>
                      </dl>
                      <a href={`${base}/account/connections/${connection.id}`}>
                        Permissions and disconnect
                      </a>
                    </div>
                  </details>
                </div>
              ))}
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
        Your credentials are stored securely. Each application needs your approval to use a
        connection.
      </p>
      {nextHref && (
        <a className="console-button" href={nextHref}>
          More accounts
        </a>
      )}
    </section>
  );
}
