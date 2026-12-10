import { msg, plural, number } from "@auth360/ui-localization";
import { ViewerInstant } from "@auth360/ui-localization/instant";
import type { Entitlements } from "../server/platform.functions";
export function EntitlementPanel({ summary }: { summary: Entitlements | null }) {
  if (!summary)
    return (
      <section className="rounded-lg border p-4" aria-label={msg("serverAllowance")}>
        <p role="status">{msg("serverAllowanceUnavailableRefreshToRetryOrAsk")}</p>
      </section>
    );
  return (
    <section
      className="space-y-2 rounded-lg border p-4 text-sm"
      aria-label={msg("serverAllowance")}
    >
      <h2 className="font-semibold">
        {summary.plan === "paid" ? msg("paid") : msg("free")}
        {msg("sponsoringAccountAllowance")}
      </h2>
      <p>
        {plural("allowance.usage", summary.used, {
          limit: number(summary.limit),
          remaining: number(summary.remaining),
        })}
      </p>
      <p>{msg("customerIdentityIncludesIndependentCustomerDataProductAdministration")}</p>
      {summary.plan === "paid" && (
        <p>{msg("configuredHigherCustomerIdentityAllowanceRemainsSubjectTo")}</p>
      )}
      {summary.reason === "entitlement_limit_reached" && (
        <p>
          {summary.over_limit
            ? msg("existingServersExceedAllowanceAndRemainPreserved")
            : msg("accountAllowanceIsFull")}
          {msg("newCreationIsBlocked")}
        </p>
      )}
      {summary.reason === "capacity_unavailable" && (
        <p>{msg("infrastructureCapacityIsUnavailableUpgradingDoesNotReserve")}</p>
      )}
      {summary.reason === "forbidden" && (
        <p>{msg("askWorkspaceOwnerAdminOrDeveloperToCreateServer")}</p>
      )}
      {!summary.is_sponsor ? (
        <p>{msg("askSponsoringAccountOwnerAboutAllowanceChanges")}</p>
      ) : summary.upgrade_url ? (
        <p>
          <a className="text-primary underline" href={summary.upgrade_url} rel="noreferrer">
            {msg("viewUpgradeInformation")}
          </a>
          {msg("opensInformationOnlyNoPaymentOrAutomaticActivation")}
        </p>
      ) : (
        <p>{msg("upgradesAreNotYetAvailableAskYourInstallation")}</p>
      )}
      <p className="text-xs text-muted-foreground">
        {msg("inlineSnapshot")}
        {<ViewerInstant value={summary.observed_at} />}
        {msg("inlinePolicy")}
        {summary.policy_revision}
        {msg("availabilityIsCheckedAgainOnCreationSnapshotDoes")}
      </p>
    </section>
  );
}
