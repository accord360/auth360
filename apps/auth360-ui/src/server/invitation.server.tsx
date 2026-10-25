import { NativePlatformShell } from "../features/native-platform-shell";
import type { Appearance } from "@auth360/identity-core-ui/lib/theme";
import { renderToStaticMarkup } from "react-dom/server";
import { Button } from "@auth360/identity-core-ui";
import css from "../styles/app.css?url";
export function invitationPage(
  preview?: { workspace_name: string; role: string },
  appearance: Appearance = { mode: "light", palette: "emerald" },
) {
  return (
    "<!doctype html>" +
    renderToStaticMarkup(
      <html lang="en" data-theme={appearance.mode} data-palette={appearance.palette}>
        <head>
          <meta charSet="utf-8" />
          <meta name="viewport" content="width=device-width" />
          <title>Workspace invitation · Auth360</title>
          <link rel="stylesheet" href={css} />
          <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
        </head>
        <body className="bg-background text-foreground">
          <NativePlatformShell>
            <h1 className="text-3xl font-semibold">
              {preview ? `Join ${preview.workspace_name}` : "Invitation unavailable"}
            </h1>
            {preview ? (
              <>
                <p className="my-6">
                  You have been invited as {preview.role.replaceAll("_", " ")}. Accepting adds this
                  signed-in identity to the workspace. It does not merge accounts or grant product
                  administrator access.
                </p>
                <form method="post" action="/invitations/accept">
                  <Button type="submit">Accept invitation</Button>
                </form>
              </>
            ) : (
              <>
                <p className="my-6">
                  This invitation may have expired, been revoked, or belong to a different verified
                  email address. Ask the workspace owner or an administrator for a new invitation if
                  needed.
                </p>
                <form method="post" action="/auth/logout">
                  <Button type="submit" variant="outline">
                    Sign out to use another account
                  </Button>
                </form>
              </>
            )}
            <a className="mt-8 inline-block text-primary underline" href="/workspaces">
              Return to Auth360
            </a>
          </NativePlatformShell>
        </body>
      </html>,
    )
  );
}
