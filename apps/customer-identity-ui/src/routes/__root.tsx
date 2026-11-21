import { publicPath } from "../lib/base-path";
import { HeadContent, Outlet, Scripts, createRootRoute } from "@tanstack/react-router";
import css from "../styles/app.css?url";
export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "Customer Identity · Auth360" },
    ],
    links: [
      { rel: "stylesheet", href: css },
      { rel: "icon", type: "image/svg+xml", href: publicPath("/favicon.svg") },
    ],
  }),
  shellComponent: ({ children }) => (
    <html lang="en" suppressHydrationWarning>
      <head>
        <HeadContent />
      </head>
      <body>
        {children}
        <Scripts />
      </body>
    </html>
  ),
  component: Outlet,
  errorComponent: () => (
    <main className="p-10">
      <h1>Unable to load this page</h1>
      <a href={publicPath("/")}>Return home</a>
    </main>
  ),
  notFoundComponent: () => (
    <main className="p-10">
      <h1>Page unavailable</h1>
      <a href={publicPath("/")}>Return home</a>
    </main>
  ),
});
