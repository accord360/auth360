import { msg } from "@auth360/ui-localization";
/** Summarize authorized metadata without claiming that registration proves protocol readiness. */
export function readinessEvidence(
  kind: "keys" | "applications",
  items: Record<string, unknown>[],
  hasMore: boolean,
): string {
  if (kind === "keys") {
    if (items.some((item) => item.status === "active"))
      return msg("activeSigningKeyIsRegisteredDiscoveryConfirmsWhether");
    if (hasMore) return msg("noActiveSigningKeyInLoadedResultsReview");
    return items.length
      ? msg("noActiveSigningKeyActivateStagedKeyBefore")
      : msg("noSigningKeysConfiguredStageKeyThenActivate");
  }
  if (items.some((item) => item.enabled === true))
    return msg("enabledApplicationsAreRegisteredReviewTheirGrantCallback");
  if (hasMore) return msg("noEnabledApplicationInLoadedResultsReviewAll");
  return items.length
    ? msg("noEnabledApplicationsConfigureAndEnableApplicationTo")
    : msg("noApplicationsRegisteredRegisterAndEnableApplicationTo");
}
