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
  const rows = [
    ...(!application
      ? [
          {
            label: "Allow passwords",
            before: current.passwords_allowed === true,
            after:
              proposed.allow_passwords == null
                ? current.passwords_allowed === true
                : proposed.allow_passwords === true,
            requirement: false,
          },
          {
            label: "Allow passkeys",
            before: current.passkeys_allowed === true,
            after: proposed.allow_passkeys === true,
            requirement: false,
          },
        ]
      : []),
    {
      label: "Require passkeys",
      before: current.passkey_required === true,
      after: proposed.require_passkey === true,
      requirement: true,
    },
  ];
  const value = (enabled: boolean, requirement: boolean) =>
    requirement ? (enabled ? "Required" : "Not required") : enabled ? "Allowed" : "Disabled";
  return (
    <div className="grid gap-6">
      {blockers.length > 0 && (
        <Panel
          title="Changes cannot be applied"
          description="Resolve the issues below, then return to Authentication methods and preview again."
        >
          <p role="alert">
            Apply changes is unavailable because this proposal conflicts with current sign-in
            requirements.
          </p>
          <Button type="button" disabled aria-describedby="policy-blocked-reason">
            Apply changes — blocked
          </Button>
          <p id="policy-blocked-reason" className="mt-3">
            {blockingApplicationCount > 0
              ? `${blockingApplicationCount} application${blockingApplicationCount === 1 ? " still requires" : "s still require"} passkeys. Review the application requirements below.`
              : "The safety checks below explain what must change first."}
          </p>
          {blockingApplicationCount > 0 && (
            <section
              aria-label="Applications blocking this change"
              className="mt-5 rounded-lg border p-4"
            >
              <h3 className="font-semibold">Applications requiring passkeys</h3>
              <p className="mt-2">
                The directory cannot disable passkeys while these applications require them. Review
                each requirement; no application setting is changed automatically.
              </p>
              {canReadApplications ? (
                <ul className="mt-3 space-y-3">
                  {blockingApplications.map((app) => (
                    <li key={app.id}>
                      <strong>{app.name}</strong>
                      <span className="mx-2">— Passkeys required</span>
                      <a className="console-button" href={app.href}>
                        Review {app.name} authentication
                      </a>
                    </li>
                  ))}
                </ul>
              ) : (
                <p>
                  Application read permission is required to view their names. Ask an application
                  administrator to review the requirements.
                </p>
              )}
              {blockingApplicationCount > blockingApplications.length && canReadApplications && (
                <p className="mt-3">
                  Showing {blockingApplications.length} of {blockingApplicationCount} blocking
                  applications. <a href={applicationsHref}>Open all applications</a>
                </p>
              )}
            </section>
          )}
        </Panel>
      )}
      <Panel
        title="Review authentication changes"
        description={
          application
            ? `Application: ${String(proposed.client_id)}. Directory allowances are unchanged.`
            : "Review the current and proposed policy for this identity directory before applying it."
        }
      >
        <div className="overflow-x-auto">
          <table
            className="policy-review-table"
            aria-label="Current and proposed authentication policy"
          >
            <thead>
              <tr className="border-b">
                <th className="p-3">Setting</th>
                <th className="p-3">Current</th>
                <th className="p-3">Proposed</th>
                <th className="p-3">Change</th>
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
                    {row.before !== row.after ? <StatusBadge value="Changed" /> : "Unchanged"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
      <Panel
        title="Impact and safety checks"
        description={
          blockers.length
            ? "Changes cannot be applied until these issues are resolved."
            : "The current safety check allows this proposal. It will be checked again when you apply."
        }
      >
        <dl className="grid gap-3 sm:grid-cols-2">
          <div>
            <dt className="text-sm text-muted-foreground">Active customers without a passkey</dt>
            <dd className="text-xl font-semibold">{Number(current.unenrolled_users)}</dd>
          </div>
          <div>
            <dt className="text-sm text-muted-foreground">
              Customers relying only on passkeys under the proposal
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
            ? "Applying this application policy revokes its existing grants."
            : "Applying changed directory policy signs affected customers out."}{" "}
          Customers must sign in using a permitted method. Passwords and passkeys are preserved;
          application permissions and assignments stay in force.
        </p>
      </Panel>
      <div className="flex flex-wrap items-center gap-4">
        {actions}
        <a className="console-button" href={back}>
          Back to edit
        </a>
      </div>
    </div>
  );
}
