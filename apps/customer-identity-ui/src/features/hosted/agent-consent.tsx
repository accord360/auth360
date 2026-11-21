import type { components } from "@auth360/customer-identity-api-client";
import { Field, FieldLabel, FieldDescription } from "@auth360/identity-core-ui";
import { ConsentAccount, ConsentPermissions, consentDuration } from "./consent";

type Delegation = components["schemas"]["AgentConsent"];
type Connection = components["schemas"]["ConsentConnection"];

/** Native SSR consent: all identity, scope and lifetime decisions come from the API. */
export function AgentDelegationConsent({
  delegation,
  loginScopes,
  profile,
  directory,
  csrf,
  connectionCsrf,
  authenticated,
  reconnects,
  differentPermissions,
  error,
  durationUnavailable = false,
}: {
  delegation: Delegation;
  loginScopes: string[];
  profile: { display_name: string; identifier: string };
  directory: string;
  csrf: string;
  connectionCsrf: string;
  authenticated: boolean;
  reconnects: Connection[];
  differentPermissions: boolean;
  error?: string;
  durationUnavailable?: boolean;
}) {
  const duration = consentDuration(delegation.authorization_duration_seconds);
  const base = `/identity-directories/${directory}`;
  const connectionControls = (
    <>
      {reconnects.map((connection) => (
        <form
          key={connection.id}
          method="post"
          action={`${base}/connections/${delegation.connector_id}/start`}
          className="mb-3"
        >
          <input type="hidden" name="_csrf" value={connectionCsrf} />
          <input type="hidden" name="return_to_consent" value="true" />
          <input type="hidden" name="reconnect_id" value={connection.id} />
          <p className="mb-2 break-all text-sm">
            {connection.account_email ??
              `Email unavailable · account ending ${connection.subject.slice(-4)}`}
          </p>
          <button
            disabled={durationUnavailable}
            className="rounded-lg border bg-background px-3 py-2 text-sm disabled:opacity-50"
          >
            Reconnect {delegation.service}
          </button>
        </form>
      ))}
      <form
        method="post"
        action={`${base}/connections/${delegation.connector_id}/start`}
        className="mb-5"
      >
        <input type="hidden" name="_csrf" value={connectionCsrf} />
        <input type="hidden" name="return_to_consent" value="true" />
        <button
          disabled={durationUnavailable}
          className="rounded-lg border bg-background px-3 py-2 text-sm disabled:opacity-50"
        >
          {differentPermissions && !reconnects.length
            ? "Connect with requested permissions"
            : reconnects.length || delegation.connections.length
              ? "Connect a different account"
              : `Connect ${delegation.service}`}
        </button>
        {differentPermissions && (
          <p className="mt-2 text-xs leading-5">
            Your saved connection has different permissions. You can use the same account to approve
            this request separately.
          </p>
        )}
      </form>
    </>
  );
  return (
    <>
      <p className="sr-only">
        {delegation.is_agent
          ? "Delegate access to this agent"
          : "Approve this application's access"}{" "}
        using the account and permissions below.
      </p>
      {error && (
        <p role="alert" className="mt-4 rounded-lg border border-destructive p-3 text-sm">
          {error}
        </p>
      )}
      <div className="agent-consent-grid">
        <section aria-label="Requested access" className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
            Service
          </p>
          <h2 className="mt-1 break-words text-lg font-semibold">{delegation.service}</h2>
          <ConsentPermissions scopes={delegation.provider_scopes} />
          {loginScopes.some((scope) => scope !== "openid") && (
            <>
              <p className="text-xs font-medium text-muted-foreground">App sign-in information</p>
              <ConsentPermissions scopes={loginScopes.filter((scope) => scope !== "openid")} />
            </>
          )}
          <details className="rounded-lg border p-3 text-sm">
            <summary className="cursor-pointer font-medium">Technical permission details</summary>
            <ul className="mt-3 space-y-2">
              {delegation.provider_scopes.map((scope) => (
                <li key={scope} className="break-all font-mono text-xs">
                  {scope}
                </li>
              ))}
            </ul>
          </details>
          <div className="mt-5 space-y-3 text-sm leading-6">
            {delegation.retains_connection && (
              <p>
                <strong>Your connection stays saved.</strong> Auth360 securely keeps this account
                connected for later approved use, even after this approval ends, until you
                disconnect or the service ends the connection.
              </p>
            )}
            <p>
              <strong>This approval is separate.</strong> After {duration}, {delegation.name} needs
              a new approval to obtain more access. Access already issued and requests already sent
              follow the service’s expiry and revocation rules.
            </p>
          </div>
        </section>
        <section aria-label="Approve delegation" className="min-w-0 rounded-xl bg-muted/30 p-4">
          <ConsentAccount
            displayName={profile.display_name}
            identifier={profile.identifier}
            csrf={csrf}
            restartRequired={authenticated}
            compact
          />
          <div className="mb-5 rounded-lg border bg-background p-3">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <p className="text-xs text-muted-foreground">Requested approval period</p>
              <p className="text-base font-semibold">{duration}</p>
            </div>
            <p className="mt-1 text-xs leading-5 text-muted-foreground">
              Configured by the application developer. Accept or decline this request.
            </p>
          </div>
          {!delegation.connections.length && (
            <p className="mb-3 text-sm">
              Connect your service account to review and approve access.
            </p>
          )}
          {delegation.connections.length ? (
            <details className="mb-5 rounded-lg border p-3 text-sm">
              <summary className="cursor-pointer font-medium">Manage service connection</summary>
              <div className="mt-3">{connectionControls}</div>
            </details>
          ) : (
            connectionControls
          )}
          <form id="agent-consent-decision" method="post" className="space-y-4">
            <input type="hidden" name="_csrf" value={csrf} />
            <Field>
              <FieldLabel htmlFor="consent-connection">Service account</FieldLabel>
              <select
                id="consent-connection"
                name="connection"
                required
                className="block w-full min-w-0 rounded-lg border bg-background p-2 text-sm"
                defaultValue={
                  delegation.connections.length === 1
                    ? `${delegation.connections[0].id}:${delegation.connections[0].generation}`
                    : ""
                }
              >
                <option value="" disabled>
                  Choose your connected account
                </option>
                {delegation.connections.map((connection) => (
                  <option key={connection.id} value={`${connection.id}:${connection.generation}`}>
                    {connection.account_email ??
                      `Email unavailable · account ending ${connection.subject.slice(-4)}`}
                  </option>
                ))}
              </select>
              <FieldDescription>Only the selected account can be used.</FieldDescription>
            </Field>
          </form>
          <p className="mt-5 text-xs leading-5 text-muted-foreground">
            Review or revoke application approvals in{" "}
            <a href={`${base}/account/agent-grants`} className="underline">
              Agent access
            </a>
            . Disconnect saved services in{" "}
            <a href={`${base}/account/connections`} className="underline">
              Connections
            </a>
            .{" "}
            <a href={`${base}/account/access-history`} className="underline">
              View access history
            </a>
            .
          </p>
        </section>
      </div>
      <div className="agent-consent-actions">
        <p className="text-xs text-muted-foreground">
          The application may share permitted data with its model.
        </p>
        <div className="flex gap-3">
          <button
            form="agent-consent-decision"
            name="approve"
            value="false"
            formNoValidate
            className="rounded-lg border bg-background px-4 py-2.5 text-sm"
          >
            Cancel
          </button>
          <button
            form="agent-consent-decision"
            name="approve"
            value="true"
            disabled={durationUnavailable || !delegation.connections.length}
            className="rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-primary-foreground disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring"
          >
            Allow for {duration}
          </button>
        </div>
      </div>
    </>
  );
}
