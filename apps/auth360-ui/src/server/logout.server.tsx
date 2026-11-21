import { renderToStaticMarkup } from "react-dom/server";
import type { Appearance } from "@auth360/identity-core-ui/lib/theme";
import { Button } from "@auth360/identity-core-ui/components/button";
import { ShieldCheck } from "lucide-react";
import css from "../styles/app.css?url";

export function logoutPage(appearance: Appearance) {
  return (
    "<!doctype html>" +
    renderToStaticMarkup(
      <html lang="en" data-theme={appearance.mode} data-palette={appearance.palette}>
        <head>
          <meta charSet="utf-8" />
          <meta name="viewport" content="width=device-width, initial-scale=1" />
          <title>Sign out · Auth360</title>
          <link rel="stylesheet" href={css} />
          <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
        </head>
        <body className="bg-background text-foreground">
          <main className="min-h-dvh grid place-items-center p-4">
            <section className="w-full max-w-md rounded-xl border bg-card p-6 space-y-5">
              <ShieldCheck className="text-primary" size={28} aria-hidden="true" />
              <h1 className="text-xl font-semibold">Sign out of Auth360?</h1>
              <p className="text-muted-foreground">
                You’ll need to sign in again to access your workspaces.
              </p>
              <div className="flex justify-end gap-3">
                <Button asChild variant="outline">
                  <a href="/workspaces">Cancel</a>
                </Button>
                <form method="post" action="/auth/logout">
                  <Button type="submit">Sign out</Button>
                </form>
              </div>
            </section>
          </main>
        </body>
      </html>,
    )
  );
}
