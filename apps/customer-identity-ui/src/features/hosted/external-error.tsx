import { messageRef, localized, msg } from "@auth360/ui-localization";
/** Fixed public messages only: never render provider-supplied error descriptions or identity evidence. */
export function externalSignInError(reason: string | null, signupPolicy?: string) {
  const messages: Record<string, string> = localized({
    cancelled: messageRef("signInWasCancelledOrDeclinedByProvider"),
    rejected: messageRef("weCouldNotCompleteSignInWithProvider"),
    invalid: messageRef("signInAttemptIsInvalidOrHasExpired"),
    unavailable: messageRef("signInServiceIsTemporarilyUnavailablePleaseTry"),
  });
  if (!reason || !Object.hasOwn(messages, reason)) return null;
  return (
    <section
      role="alert"
      className="rounded-lg border border-destructive/40 bg-destructive/10 p-4 space-y-2"
    >
      <h2 className="font-semibold">{msg("signInCouldNotBeCompleted")}</h2>
      <p>{messages[reason]}</p>
      {reason === "rejected" && signupPolicy && signupPolicy !== "open" && (
        <p>{msg("serviceDoesNotAllowNewAccountsThroughExternal")}</p>
      )}
    </section>
  );
}
