import { favicon } from "@auth360/identity-core-ui/lib/theme";
import { AuthMark } from "@auth360/identity-core-ui/components/auth-mark";
import { translateKnown, msg, currentLocale } from "@auth360/ui-localization";
import { UIStrings } from "@auth360/identity-core-ui";
import { renderToStaticMarkup } from "react-dom/server";
import type { Appearance } from "@auth360/identity-core-ui/lib/theme";
import { Button } from "@auth360/identity-core-ui/components/button";
import css from "../styles/app.css?url";

export function logoutPage(appearance: Appearance) {
  return (
    "<!doctype html>" +
    renderToStaticMarkup(
      <html lang={currentLocale()} data-theme={appearance.mode} data-palette={appearance.palette}>
        <head>
          <meta charSet="utf-8" />
          <meta name="viewport" content="width=device-width, initial-scale=1" />
          <title>{msg("signOutAuth360")}</title>
          <link rel="stylesheet" href={css} />
          <link
            rel="icon"
            href={favicon(appearance.mode)}
            type="image/svg+xml"
          />
        </head>
        <body className="bg-background text-foreground">
          <UIStrings translate={translateKnown}>
            <main className="min-h-dvh grid place-items-center p-4">
              <section className="w-full max-w-md rounded-xl border bg-card p-6 space-y-5">
                <AuthMark size={28} />
                <h1 className="text-xl font-semibold">{msg("signOutOfAuth360")}</h1>
                <p className="text-muted-foreground">{msg("youLlNeedToSignInAgainTo")}</p>
                <div className="flex justify-end gap-3">
                  <Button asChild variant="outline">
                    <a href="/workspaces">{msg("cancel")}</a>
                  </Button>
                  <form method="post" action="/auth/logout">
                    <Button type="submit">{msg("signOut")}</Button>
                  </form>
                </div>
                <footer className="text-xs text-muted-foreground">{msg("accord360Product")}</footer>
              </section>
            </main>
          </UIStrings>
        </body>
      </html>,
    )
  );
}
