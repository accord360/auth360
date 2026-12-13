import { favicon } from "@auth360/identity-core-ui/lib/theme";
import { AuthMark } from "@auth360/identity-core-ui/components/auth-mark";
import { msg, translateKnown, currentLocale } from "@auth360/ui-localization";
import { UIStrings } from "@auth360/identity-core-ui";
import { renderToStaticMarkup } from "react-dom/server";
import type { Appearance } from "@auth360/identity-core-ui/lib/theme";
import { Button } from "@auth360/identity-core-ui/components/button";
import css from "../styles/app.css?url";

export function statusPage(appearance: Appearance, cancelled = false) {
  const title = cancelled ? msg("signInCancelled") : msg("unableToCompleteThisRequest");
  return (
    "<!doctype html>" +
    renderToStaticMarkup(
      <html lang={currentLocale()} data-theme={appearance.mode} data-palette={appearance.palette}>
        <head>
          <meta charSet="utf-8" />
          <meta name="viewport" content="width=device-width, initial-scale=1" />
          <title>
            {title}
            {msg("auth360TitleSuffix")}
          </title>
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
                <h1 className="text-xl font-semibold">{title}</h1>
                <p className="text-muted-foreground">
                  {cancelled
                    ? msg("youCancelledSignInAttemptYouCanStart")
                    : msg("pleaseTryAgainIfSignInWasInterrupted")}
                </p>
                <div className="flex flex-wrap gap-3">
                  <Button asChild>
                    <a href="/auth/start">{msg("signInAgain")}</a>
                  </Button>
                  <Button asChild variant="outline">
                    <a href="/">{msg("returnToAuth360")}</a>
                  </Button>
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
