import { msg } from "@auth360/ui-localization";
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
              msg("emailUnavailableAccountEnding", { v0: connection.subject.slice(-4) })}
          </p>
          <button
            disabled={durationUnavailable}
            className="rounded-lg border bg-background px-3 py-2 text-sm disabled:opacity-50"
          >
            {msg("reconnect")}
            {delegation.service}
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
            ? msg("connectWithRequestedPermissions")
            : reconnects.length || delegation.connections.length
              ? msg("connectDifferentAccount")
              : msg("connectNamedProvider", { v0: delegation.service })}
        </button>
        {differentPermissions && (
          <p className="mt-2 text-xs leading-5">
            {msg("yourSavedConnectionHasDifferentPermissionsYouCan")}
          </p>
        )}
      </form>
    </>
  );
  return (
    <>
      <p className="sr-only">
        {delegation.is_agent ? msg("delegateAccessToAgent") : msg("approveApplicationAccess")}{" "}
        {msg("usingAccountAndPermissionsBelow")}
      </p>
      {error && (
        <p role="alert" className="mt-4 rounded-lg border border-destructive p-3 text-sm">
          {error}
        </p>
      )}
      <div className="agent-consent-grid">
        <section aria-label={msg("requestedAccess")} className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
            {msg("service")}
          </p>
          <h2 className="mt-1 break-words text-lg font-semibold">{delegation.service}</h2>
          <ConsentPermissions scopes={delegation.provider_scopes} />
          {loginScopes.some((scope) => scope !== "openid") && (
            <>
              <p className="text-xs font-medium text-muted-foreground">
                {msg("appSignInInformation")}
              </p>
              <ConsentPermissions scopes={loginScopes.filter((scope) => scope !== "openid")} />
            </>
          )}
          <details className="rounded-lg border p-3 text-sm">
            <summary className="cursor-pointer font-medium">
              {msg("technicalPermissionDetails")}
            </summary>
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
                <strong>{msg("yourConnectionStaysSaved")}</strong>
                {msg("auth360SecurelyKeepsAccountConnectedForLater")}
              </p>
            )}
            <p>
              <strong>{msg("approvalIsSeparate")}</strong>
              {msg("inlineAfter")}
              {duration}, {delegation.name}
              {msg("needsNewApprovalToObtainMoreAccessAccess")}
            </p>
          </div>
        </section>
        <section
          data-consent-approval=""
          aria-label={msg("approveDelegation")}
          className="min-w-0 rounded-xl bg-muted/30 p-4"
        >
          <ConsentAccount
            displayName={profile.display_name}
            identifier={profile.identifier}
            csrf={csrf}
            restartRequired={authenticated}
            compact
          />
          <div className="mb-5 rounded-lg border bg-background p-3">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <p className="text-xs text-muted-foreground">{msg("requestedApprovalPeriod")}</p>
              <p className="text-base font-semibold">{duration}</p>
            </div>
            <p className="mt-1 text-xs leading-5 text-muted-foreground">
              {msg("requestedByApplicationAcceptOrDeclineRequest")}
            </p>
          </div>
          {!delegation.connections.length && (
            <p className="mb-3 text-sm">{msg("connectYourServiceAccountToReviewAndApprove")}</p>
          )}
          {delegation.connections.length ? (
            <details className="mb-5 rounded-lg border p-3 text-sm">
              <summary className="cursor-pointer font-medium">
                {msg("manageServiceConnection")}
              </summary>
              <div className="mt-3">{connectionControls}</div>
            </details>
          ) : (
            connectionControls
          )}
          <form id="agent-consent-decision" method="post" className="space-y-4">
            <input type="hidden" name="_csrf" value={csrf} />
            <Field>
              <FieldLabel htmlFor="consent-connection">{msg("serviceAccount")}</FieldLabel>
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
                  {msg("chooseYourConnectedAccount")}
                </option>
                {delegation.connections.map((connection) => (
                  <option key={connection.id} value={`${connection.id}:${connection.generation}`}>
                    {connection.account_email ??
                      msg("emailUnavailableAccountEnding", { v0: connection.subject.slice(-4) })}
                  </option>
                ))}
              </select>
              <FieldDescription>{msg("onlySelectedAccountCanBeUsed")}</FieldDescription>
            </Field>
          </form>
          <p className="mt-5 text-xs leading-5 text-muted-foreground">
            {msg("reviewOrRevokeApplicationApprovalsIn")}{" "}
            <a href={`${base}/account/agent-grants`} className="underline">
              {msg("agentAccess")}
            </a>
            {msg("disconnectSavedServicesIn")}{" "}
            <a href={`${base}/account/connections`} className="underline">
              {msg("connections")}
            </a>
            .{" "}
            <a href={`${base}/account/access-history`} className="underline">
              {msg("viewAccessHistory")}
            </a>
            .
          </p>
        </section>
      </div>
      <div className="agent-consent-actions">
        <p className="text-xs text-muted-foreground">
          {msg("applicationMaySharePermittedDataWithItsModel")}
        </p>
        <div className="flex gap-3">
          <button
            form="agent-consent-decision"
            name="approve"
            value="false"
            formNoValidate
            className="rounded-lg border bg-background px-4 py-2.5 text-sm"
          >
            {msg("cancel")}
          </button>
          <button
            form="agent-consent-decision"
            name="approve"
            value="true"
            disabled={durationUnavailable || !delegation.connections.length}
            className="rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-primary-foreground disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring"
          >
            {msg("allowFor")}
            {duration}
          </button>
        </div>
      </div>
    </>
  );
}
