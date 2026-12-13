import { favicon } from "@auth360/identity-core-ui/lib/theme";
import { enumLabel, msg, translateKnown, currentLocale } from "@auth360/ui-localization";
import { UIStrings } from "@auth360/identity-core-ui";
import { NativePlatformShell } from "../features/native-platform-shell";
import type { Appearance } from "@auth360/identity-core-ui/lib/theme";
import { renderToStaticMarkup } from "react-dom/server";
import { Button } from "@auth360/identity-core-ui";
import css from "../styles/app.css?url";
export function invitationPage(
  preview?: { workspace_name: string; role: string },
  appearance: Appearance = { mode: "light", palette: "accord360" },
) {
  return (
    "<!doctype html>" +
    renderToStaticMarkup(
      <html lang={currentLocale()} data-theme={appearance.mode} data-palette={appearance.palette}>
        <head>
          <meta charSet="utf-8" />
          <meta name="viewport" content="width=device-width" />
          <title>{msg("workspaceInvitationAuth360")}</title>
          <link rel="stylesheet" href={css} />
          <link
            rel="icon"
            type="image/svg+xml"
            href={favicon(appearance.mode)}
          />
        </head>
        <body className="bg-background text-foreground">
          <UIStrings translate={translateKnown}>
            <NativePlatformShell>
              <h1 className="text-3xl font-semibold">
                {preview
                  ? msg("joinParameter", { v0: preview.workspace_name })
                  : msg("invitationUnavailable")}
              </h1>
              {preview ? (
                <>
                  <p className="my-6">
                    {msg("youHaveBeenInvitedAs")}
                    {enumLabel(preview.role)}
                    {msg("acceptingAddsSignedInIdentityToWorkspaceIt")}
                  </p>
                  <form method="post" action="/invitations/accept">
                    <Button type="submit">{msg("acceptInvitation")}</Button>
                  </form>
                </>
              ) : (
                <>
                  <p className="my-6">{msg("invitationMayHaveExpiredBeenRevokedOrBelong")}</p>
                  <form method="post" action="/auth/logout">
                    <Button type="submit" variant="outline">
                      {msg("signOutToUseAnotherAccount")}
                    </Button>
                  </form>
                </>
              )}
              <a className="mt-8 inline-block text-primary underline" href="/workspaces">
                {msg("returnToAuth360")}
              </a>
            </NativePlatformShell>
          </UIStrings>
        </body>
      </html>,
    )
  );
}
