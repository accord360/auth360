import { msg, messageRef, localized } from "@auth360/ui-localization";
import { BadgeCheck, UserRound, Mail, Clock3, KeyRound } from "lucide-react";

export function ConsentAccount({
  displayName,
  identifier,
  csrf,
  restartRequired,
  compact = false,
}: {
  displayName: string;
  identifier: string;
  csrf: string;
  restartRequired: boolean;
  compact?: boolean;
}) {
  return (
    <section
      data-consent-account=""
      aria-label={msg("signedInCustomer")}
      className={compact ? "mb-5" : "my-5 rounded-xl border bg-muted/30 p-4"}
    >
      <p className="text-xs font-medium text-muted-foreground">{msg("customerApprovingRequest")}</p>
      <p className="mt-2 break-words font-semibold">{displayName}</p>
      <p className="mt-1 break-all text-sm text-muted-foreground">{identifier}</p>
      <form method="post" className="mt-3">
        <input type="hidden" name="_csrf" value={csrf} />
        <button
          name="_action"
          value="switch_account"
          className="rounded text-sm font-medium text-primary underline underline-offset-4 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring"
        >
          {msg("useDifferentAccount")}
        </button>
      </form>
      {restartRequired && (
        <p className="mt-2 text-xs leading-5 text-muted-foreground">
          {compact
            ? msg("changingAccountsCancelsRequest")
            : msg("switchingAccountsCancelsRequestSignInAgainThen")}
        </p>
      )}
    </section>
  );
}

const permissions = localized({
  openid: {
    icon: BadgeCheck,
    title: messageRef("confirmYourIdentity"),
    description: messageRef("identifyYourAccountWhenYouSignIn"),
  },
  profile: {
    icon: UserRound,
    title: messageRef("viewYourBasicProfile"),
    description: messageRef("accessProfileInformationAvailableToApplicationSuchAs"),
  },
  email: {
    icon: Mail,
    title: messageRef("viewYourEmailAddress"),
    description: messageRef("accessYourEmailAddressAndItsVerificationStatus"),
  },
  "https://www.googleapis.com/auth/calendar.freebusy": {
    icon: Clock3,
    title: messageRef("checkWhenYouAreAvailable"),
    description: messageRef("viewBusyAndFreeTimesInYourCalendar"),
  },
  "https://www.googleapis.com/auth/calendar.readonly": {
    icon: Clock3,
    title: messageRef("readYourCalendarsAndEvents"),
    description: messageRef("viewCalendarsEventDatesAndDetailsDoesNot"),
  },
  "https://www.googleapis.com/auth/gmail.readonly": {
    icon: Mail,
    title: messageRef("readYourEmail"),
    description: messageRef("searchAndReadMessagesInConnectedMailbox"),
  },
  "https://www.googleapis.com/auth/gmail.compose": {
    icon: Mail,
    title: messageRef("manageDraftsAndSendEmail"),
    description: messageRef("createAndManageDraftsAndSendMessagesFrom"),
  },
  id: {
    icon: BadgeCheck,
    title: messageRef("identifyYourSalesforceAccount"),
    description: messageRef("readAccountIdentitySuppliedBySalesforce"),
  },
  refresh_token: {
    icon: Clock3,
    title: messageRef("keepThisServiceConnected"),
    description: messageRef("securelyRenewServiceAccessForLaterApprovedUse"),
  },
  offline_access: {
    icon: Clock3,
    title: messageRef("maintainAccessWhenYouAreAway"),
    description: messageRef("requestRenewedAccessWithoutAskingYouToSign"),
  },
});
/** Presentation only: unknown provider-defined scopes remain visible verbatim. */
export function permissionLabel(scope: string): string {
  return permissions[scope as keyof typeof permissions]?.title ?? scope;
}
export function ConsentPermissions({ scopes }: { scopes: string[] }) {
  return (
    <ul
      className="my-4 divide-y rounded-xl border px-4"
      data-consent-permissions=""
      aria-label={msg("requestedPermissions")}
    >
      {scopes.map((scope) => {
        const known = permissions[scope as keyof typeof permissions];
        const Icon = known?.icon ?? KeyRound;
        return (
          <li key={scope} className="flex gap-3 py-3">
            <span className="mt-0.5 self-start shrink-0 rounded-lg bg-primary/10 p-2 text-primary">
              <Icon className="size-5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <p className="break-words text-sm font-medium">{known?.title ?? scope}</p>
              <p className="mt-1 break-words text-sm leading-5 text-muted-foreground">
                {known?.description ?? msg("additionalPermissionRequestedByApplication")}
              </p>
            </div>
          </li>
        );
      })}
    </ul>
  );
}

/** Exact duration text; never rounds a longer permission into a shorter promise. */
export function consentDuration(seconds: number): string {
  if (!Number.isSafeInteger(seconds) || seconds < 1 || seconds > 86400)
    throw new Error(msg("invalidApprovalDuration"));
  if (seconds % 3600 === 0)
    return msg("adjacentTextParts", {
      v0: seconds / 3600,
      v1: seconds === 3600 ? "hour" : "hours",
    });
  if (seconds % 60 === 0)
    return msg("adjacentTextParts", {
      v0: seconds / 60,
      v1: seconds === 60 ? "minute" : "minutes",
    });
  return msg("adjacentTextParts", { v0: seconds, v1: seconds === 1 ? "second" : "seconds" });
}
