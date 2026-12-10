import { messageRef, localized, msg, plural, number } from "@auth360/ui-localization";
import type { ReactNode } from "react";
import { Panel, StatusBadge, Button } from "@auth360/identity-core-ui";
export function PolicyReview({
  current,
  proposed,
  blockers,
  actions,
  back,
  blockingApplications = [],
  blockingApplicationCount = 0,
  applicationsHref,
  canReadApplications = true,
}: {
  current: Record<string, unknown>;
  proposed: Record<string, unknown>;
  blockers: string[];
  actions: ReactNode;
  back: string;
  blockingApplications?: { id: string; name: string; href: string }[];
  blockingApplicationCount?: number;
  applicationsHref?: string;
  canReadApplications?: boolean;
}) {
  const application = typeof proposed.client_id === "string";
  const rows = localized([
    ...(!application
      ? [
          {
            label: messageRef("allowPasswords"),
            before: current.passwords_allowed === true,
            after:
              proposed.allow_passwords == null
                ? current.passwords_allowed === true
                : proposed.allow_passwords === true,
            requirement: false,
          },
          {
            label: messageRef("allowPasskeys"),
            before: current.passkeys_allowed === true,
            after: proposed.allow_passkeys === true,
            requirement: false,
          },
        ]
      : []),
    {
      label: messageRef("requirePasskeys"),
      before: current.passkey_required === true,
      after: proposed.require_passkey === true,
      requirement: true,
    },
  ]);
  const value = (enabled: boolean, requirement: boolean) =>
    requirement
      ? enabled
        ? msg("required")
        : msg("notRequired")
      : enabled
        ? msg("allowed")
        : msg("disabled");
  return (
    <div className="grid gap-6">
      {blockers.length > 0 && (
        <Panel
          title={msg("changesCannotBeApplied")}
          description={msg("resolveIssuesBelowThenReturnToAuthenticationMethods")}
        >
          <p role="alert">{msg("applyChangesIsUnavailableBecauseProposalConflictsWith")}</p>
          <Button type="button" disabled aria-describedby="policy-blocked-reason">
            {msg("applyChangesBlocked")}
          </Button>
          <p id="policy-blocked-reason" className="mt-3">
            {blockingApplicationCount > 0
              ? plural("policy.blockingApplications", blockingApplicationCount)
              : msg("safetyChecksBelowExplainWhatMustChangeFirst")}
          </p>
          {blockingApplicationCount > 0 && (
            <section
              aria-label={msg("applicationsBlockingChange")}
              className="mt-5 rounded-lg border p-4"
            >
              <h3 className="font-semibold">{msg("applicationsRequiringPasskeys")}</h3>
              <p className="mt-2">
                {msg("directoryCannotDisablePasskeysWhileTheseApplicationsRequire")}
              </p>
              {canReadApplications ? (
                <ul className="mt-3 space-y-3">
                  {blockingApplications.map((app) => (
                    <li key={app.id}>
                      <strong>{app.name}</strong>
                      <span className="mx-2">{msg("passkeysRequired")}</span>
                      <a className="console-button" href={app.href}>
                        {msg("reviewApplicationAuthentication", { name: app.name })}
                      </a>
                    </li>
                  ))}
                </ul>
              ) : (
                <p>{msg("applicationReadPermissionIsRequiredToViewTheir")}</p>
              )}
              {blockingApplicationCount > blockingApplications.length && canReadApplications && (
                <p className="mt-3">
                  {msg("showingBlockingApplications", {
                    shown: number(blockingApplications.length),
                    total: number(blockingApplicationCount),
                  })}
                  <a href={applicationsHref}>{msg("openAllApplications")}</a>
                </p>
              )}
            </section>
          )}
        </Panel>
      )}
      <Panel
        title={msg("reviewAuthenticationChanges")}
        description={
          application
            ? msg("applicationPolicyAllowancesUnchanged", { v0: String(proposed.client_id) })
            : msg("reviewCurrentAndProposedPolicyForIdentityDirectory")
        }
      >
        <div className="overflow-x-auto">
          <table
            className="policy-review-table"
            aria-label={msg("currentAndProposedAuthenticationPolicy")}
          >
            <thead>
              <tr className="border-b">
                <th className="p-3">{msg("setting")}</th>
                <th className="p-3">{msg("current")}</th>
                <th className="p-3">{msg("proposed")}</th>
                <th className="p-3">{msg("change")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr
                  key={row.label}
                  className={row.before !== row.after ? "border-b bg-primary/5" : "border-b"}
                >
                  <th scope="row" className="p-3 font-medium">
                    {row.label}
                  </th>
                  <td className="p-3">{value(row.before, row.requirement)}</td>
                  <td className="p-3 font-semibold">{value(row.after, row.requirement)}</td>
                  <td className="p-3">
                    {row.before !== row.after ? <StatusBadge value="Changed" /> : msg("unchanged")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
      <Panel
        title={msg("impactAndSafetyChecks")}
        description={
          blockers.length
            ? msg("changesCannotBeAppliedUntilTheseIssuesAre")
            : msg("currentSafetyCheckAllowsProposalItWillBe")
        }
      >
        <dl className="grid gap-3 sm:grid-cols-2">
          <div>
            <dt className="text-sm text-muted-foreground">
              {msg("activeCustomersWithoutPasskey")}
            </dt>
            <dd className="text-xl font-semibold">{Number(current.unenrolled_users)}</dd>
          </div>
          <div>
            <dt className="text-sm text-muted-foreground">
              {msg("customersRelyingOnlyOnPasskeysUnderProposal")}
            </dt>
            <dd className="text-xl font-semibold">{Number(current.passkey_only_users)}</dd>
          </div>
        </dl>
        {blockers.length > 0 && (
          <ul role="alert" className="mt-4 list-disc space-y-2 pl-5">
            {blockers.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        )}
        <p className="mt-4">
          {application
            ? msg("applyingApplicationPolicyRevokesItsExistingGrants")
            : msg("applyingChangedDirectoryPolicySignsAffectedCustomersOut")}{" "}
          {msg("customersMustSignInUsingPermittedMethodPasswords")}
        </p>
      </Panel>
      <div className="flex flex-wrap items-center gap-4">
        {actions}
        <a className="console-button" href={back}>
          {msg("backToEdit")}
        </a>
      </div>
    </div>
  );
}
