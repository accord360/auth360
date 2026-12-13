import { favicon } from "@auth360/identity-core-ui/lib/theme";
import { translateKnown, msg, currentLocale } from "@auth360/ui-localization";
import { UIStrings } from "@auth360/identity-core-ui";
import { NativePlatformShell } from "../features/native-platform-shell";
import type { Appearance } from "@auth360/identity-core-ui/lib/theme";
import { renderToStaticMarkup } from "react-dom/server";
import { CopyValue, Field, FieldLabel, FieldDescription } from "@auth360/identity-core-ui";
import css from "../styles/app.css?url";
// Only API-owned deployment metadata reaches this server-rendered page.
export function administratorBase(origin: string, basePath: string): string | undefined {
  try {
    const url = new URL(origin);
    if (
      !["https:", "http:"].includes(url.protocol) ||
      (url.protocol === "http:" && !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) ||
      url.origin !== origin ||
      url.username ||
      url.password ||
      !/^(?:\/[A-Za-z0-9_-]+)*$/.test(basePath)
    )
      return undefined;
    return `${origin}${basePath}/admin`;
  } catch {
    return undefined;
  }
}

export function handoffPage(
  workspace: string,
  password?: string,
  appearance: Appearance = { mode: "light", palette: "accord360" },
  administratorUrl?: string,
) {
  return (
    "<!doctype html>" +
    renderToStaticMarkup(
      <html lang={currentLocale()} data-theme={appearance.mode} data-palette={appearance.palette}>
        <head>
          <meta charSet="utf-8" />
          <meta name="viewport" content="width=device-width" />
          <title>{msg("initialAdministratorHandoffAuth360")}</title>
          <link rel="stylesheet" href={css} />
          <link
            rel="icon"
            type="image/svg+xml"
            href={favicon(appearance.mode)}
          />
        </head>
        <body className="bg-background text-foreground">
          <UIStrings translate={translateKnown}>
            <NativePlatformShell workspace={workspace}>
              <h1 className="text-3xl font-semibold">
                {password ? msg("initialAdministratorPassword") : msg("initialPasswordUnavailable")}
              </h1>
              {password ? (
                <>
                  <p className="my-6">{msg("passwordHasNowBeenConsumedSaveItBefore")}</p>
                  <Field>
                    <FieldLabel>{msg("oneTimePassword")}</FieldLabel>
                    <CopyValue
                      native
                      label={msg("initialAdministratorPassword")}
                      value={password}
                    />
                    <FieldDescription>
                      {msg("selectValueAndUseYourBrowserCopyCommand")}
                    </FieldDescription>
                  </Field>
                </>
              ) : (
                <p className="my-6">{msg("passwordMayHaveExpiredOrAlreadyBeenConsumed")}</p>
              )}
              <p className="mt-6">{msg("handoffResumeGuidance")}</p>
              {administratorUrl ? (
                <nav className="my-6 grid gap-3">
                  <a className="text-primary underline" href={`${administratorUrl}/login`}>
                    {msg("handoffAdministratorSignIn")}
                  </a>
                  <a className="text-primary underline" href={`${administratorUrl}/recovery`}>
                    {msg("recoverAdministratorAccess")}
                  </a>
                </nav>
              ) : (
                <p className="my-6">{msg("handoffAddressUnavailable")}</p>
              )}
              <p className="my-6">{msg("administratorRecoveryVerificationGuidance")}</p>
              <p className="my-6">{msg("administratorRecoveryOperatorFallback")}</p>
              <p className="mt-6">{msg("workspaceRolesDoNotGrantProductAdministratorSessions")}</p>
              <a
                className="mt-8 inline-block text-primary underline"
                href={`/workspaces/${workspace}`}
              >
                {msg("returnToWorkspace")}
              </a>
            </NativePlatformShell>
          </UIStrings>
        </body>
      </html>,
    )
  );
}
