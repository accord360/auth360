import { translateKnown, msg, currentLocale } from "@auth360/ui-localization";
import { UIStrings } from "@auth360/identity-core-ui";
import { publicPath } from "../lib/base-path";
import { HeadContent, Outlet, Scripts, createRootRoute } from "@tanstack/react-router";
import css from "../styles/app.css?url";
export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: msg("customerIdentityAuth360") },
    ],
    links: [
      { rel: "stylesheet", href: css },
      { rel: "icon", type: "image/svg+xml", href: publicPath("/favicon.svg") },
    ],
  }),
  shellComponent: ({ children }) => (
    <html lang={currentLocale()} suppressHydrationWarning>
      <head>
        <HeadContent />
      </head>
      <body>
        <UIStrings translate={translateKnown}>
          {children}
          <Scripts />
        </UIStrings>
      </body>
    </html>
  ),
  component: Outlet,
  errorComponent: () => (
    <main className="p-10">
      <h1>{msg("unableToLoadPage")}</h1>
      <a href={publicPath("/")}>{msg("returnHome")}</a>
    </main>
  ),
  notFoundComponent: () => (
    <main className="p-10">
      <h1>{msg("pageUnavailable")}</h1>
      <a href={publicPath("/")}>{msg("returnHome")}</a>
    </main>
  ),
});
