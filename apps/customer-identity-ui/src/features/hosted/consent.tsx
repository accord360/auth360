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
      aria-label="Signed-in customer"
      className={compact ? "mb-5" : "my-5 rounded-xl border bg-muted/30 p-4"}
    >
      <p className="text-xs font-medium text-muted-foreground">Customer approving this request</p>
      <p className="mt-2 break-words font-semibold">{displayName}</p>
      <p className="mt-1 break-all text-sm text-muted-foreground">{identifier}</p>
      <form method="post" className="mt-3">
        <input type="hidden" name="_csrf" value={csrf} />
        <button
          name="_action"
          value="switch_account"
          className="rounded text-sm font-medium text-primary underline underline-offset-4 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring"
        >
          Use a different account
        </button>
      </form>
      {restartRequired && (
        <p className="mt-2 text-xs leading-5 text-muted-foreground">
          {compact
            ? "Changing accounts cancels this request."
            : "Switching accounts cancels this request. Sign in again, then restart from the application."}
        </p>
      )}
    </section>
  );
}

const permissions = {
  openid: {
    icon: BadgeCheck,
    title: "Confirm your identity",
    description: "Identify your account when you sign in.",
  },
  profile: {
    icon: UserRound,
    title: "View your basic profile",
    description: "Access the profile information available to this application, such as your name.",
  },
  email: {
    icon: Mail,
    title: "View your email address",
    description: "Access your email address and its verification status.",
  },
  "https://www.googleapis.com/auth/calendar.freebusy": {
    icon: Clock3,
    title: "Check when you are available",
    description: "View busy and free times in your calendar.",
  },
  "https://www.googleapis.com/auth/calendar.readonly": {
    icon: Clock3,
    title: "Read your calendars and events",
    description: "View calendars, event dates and details. This does not permit changes.",
  },
  "https://www.googleapis.com/auth/gmail.readonly": {
    icon: Mail,
    title: "Read your email",
    description: "Search and read messages in the connected mailbox.",
  },
  "https://www.googleapis.com/auth/gmail.compose": {
    icon: Mail,
    title: "Manage drafts and send email",
    description: "Create and manage drafts and send messages from this account.",
  },
  id: {
    icon: BadgeCheck,
    title: "Identify your Salesforce account",
    description: "Read the account identity supplied by Salesforce.",
  },
  refresh_token: {
    icon: Clock3,
    title: "Keep this service connected",
    description: "Securely renew service access for later approved use.",
  },
  offline_access: {
    icon: Clock3,
    title: "Maintain access when you are away",
    description: "Request renewed access without asking you to sign in each time.",
  },
};
/** Presentation only: unknown provider-defined scopes remain visible verbatim. */
export function permissionLabel(scope: string): string {
  return permissions[scope as keyof typeof permissions]?.title ?? scope;
}
export function ConsentPermissions({ scopes }: { scopes: string[] }) {
  return (
    <ul className="my-4 divide-y rounded-xl border px-4" aria-label="Requested permissions">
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
                {known?.description ?? "Additional permission requested by this application."}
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
    throw new Error("Invalid approval duration");
  if (seconds % 3600 === 0) return `${seconds / 3600} ${seconds === 3600 ? "hour" : "hours"}`;
  if (seconds % 60 === 0) return `${seconds / 60} ${seconds === 60 ? "minute" : "minutes"}`;
  return `${seconds} ${seconds === 1 ? "second" : "seconds"}`;
}
