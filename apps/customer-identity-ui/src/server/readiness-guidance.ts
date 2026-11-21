/** Summarize authorized metadata without claiming that registration proves protocol readiness. */
export function readinessEvidence(
  kind: "keys" | "applications",
  items: Record<string, unknown>[],
  hasMore: boolean,
): string {
  if (kind === "keys") {
    if (items.some((item) => item.status === "active"))
      return "An active signing key is registered. Discovery confirms whether the signing backend can use it.";
    if (hasMore)
      return "No active signing key in the loaded results. Review all signing keys before concluding one is missing.";
    return items.length
      ? "No active signing key. Activate a staged key before issuing tokens."
      : "No signing keys configured. Stage a key, then activate it.";
  }
  if (items.some((item) => item.enabled === true))
    return "Enabled applications are registered. Review their grant, callback, scope and authentication settings; registration alone does not establish readiness.";
  if (hasMore)
    return "No enabled application in the loaded results. Review all applications before concluding one is missing.";
  return items.length
    ? "No enabled applications. Configure and enable an application to use this directory."
    : "No applications registered. Register and enable an application to use this directory.";
}
