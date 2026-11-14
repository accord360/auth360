import { renderToStaticMarkup } from "react-dom/server";
import type { Appearance } from "@auth360/identity-core-ui/lib/theme";
import { Button } from "@auth360/identity-core-ui/components/button";
import { ShieldCheck } from "lucide-react";
import css from "../styles/app.css?url";

export function statusPage(appearance: Appearance, cancelled = false) {
  const title = cancelled ? "Sign-in cancelled" : "Unable to complete this request";
  return (
    "<!doctype html>" +
    renderToStaticMarkup(
      <html lang="en" data-theme={appearance.mode} data-palette={appearance.palette}>
        <head>
          <meta charSet="utf-8" />
          <meta name="viewport" content="width=device-width, initial-scale=1" />
          <title>{title} · Auth360</title>
          <link rel="stylesheet" href={css} />
          <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
        </head>
        <body className="bg-background text-foreground">
          <main className="min-h-dvh grid place-items-center p-4">
            <section className="w-full max-w-md rounded-xl border bg-card p-6 space-y-5">
              <ShieldCheck className="text-primary" size={28} aria-hidden="true" />
              <h1 className="text-xl font-semibold">{title}</h1>
              <p className="text-muted-foreground">
                {cancelled
                  ? "You cancelled this sign-in attempt. You can start again whenever you’re ready."
                  : "Please try again. If sign-in was interrupted, start a new sign-in."}
              </p>
              <div className="flex flex-wrap gap-3">
                <Button asChild>
                  <a href="/auth/start">Sign in again</a>
                </Button>
                <Button asChild variant="outline">
                  <a href="/">Return to Auth360</a>
                </Button>
              </div>
            </section>
          </main>
        </body>
      </html>,
    )
  );
}
