/** Fixed public messages only: never render provider-supplied error descriptions or identity evidence. */
export function externalSignInError(reason: string | null, signupPolicy?: string) {
  const messages: Record<string, string> = {
    cancelled: "Sign-in was cancelled or declined by the provider. Try again when you are ready.",
    rejected:
      "We could not complete sign-in with this provider. Try again, or use your existing account sign-in method and link the provider from your account.",
    invalid:
      "This sign-in attempt is invalid or has expired. Start again from this page in the same browser.",
    unavailable:
      "The sign-in service is temporarily unavailable. Please try again shortly. If this continues, contact your administrator.",
  };
  if (!reason || !Object.hasOwn(messages, reason)) return null;
  return (
    <section
      role="alert"
      className="rounded-lg border border-destructive/40 bg-destructive/10 p-4 space-y-2"
    >
      <h2 className="font-semibold">Sign-in could not be completed</h2>
      <p>{messages[reason]}</p>
      {reason === "rejected" && signupPolicy && signupPolicy !== "open" && (
        <p>
          This directory does not allow new accounts through external sign-in. Contact your
          administrator for access. If you already have an account, sign in with your existing
          method, then link this provider from your account's linked identities.
        </p>
      )}
    </section>
  );
}
