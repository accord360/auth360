import { Toaster } from "@auth360/identity-core-ui/components/sonner";
import type { QueryClient } from "@tanstack/react-query";
import {
  HeadContent,
  Link,
  Outlet,
  Scripts,
  createRootRouteWithContext,
} from "@tanstack/react-router";
import appCss from "../styles/app.css?url";
import { themeBootstrap } from "../lib/theme";
import { Button } from "@auth360/identity-core-ui/components/button";

export const Route = createRootRouteWithContext<{ queryClient: QueryClient }>()({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "Auth360" },
    ],
    links: [
      { rel: "stylesheet", href: appCss },
      { rel: "icon", href: "/favicon.ico" },
      { rel: "icon", type: "image/png", sizes: "32x32", href: "/assets/web/favicon-32x32.png" },
      { rel: "icon", type: "image/png", sizes: "16x16", href: "/assets/web/favicon-16x16.png" },
      { rel: "apple-touch-icon", sizes: "180x180", href: "/assets/web/apple-touch-icon.png" },
      { rel: "manifest", href: "/assets/web/site.webmanifest" },
    ],
  }),
  shellComponent: ({ children }) => (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeBootstrap }} />
        <HeadContent />
      </head>
      <body>
        {children}
        <Scripts />
      </body>
    </html>
  ),
  component: () => (
    <>
      <Outlet />
      <Toaster />
    </>
  ),
  pendingComponent: () => (
    <main className="mx-auto max-w-xl px-6 py-20" role="status" aria-busy="true">
      Loading Auth360…
    </main>
  ),
  notFoundComponent: () => (
    <main className="mx-auto max-w-xl px-6 py-20">
      <h1 className="text-3xl font-semibold">Page Not Found</h1>
      <p className="my-4 text-muted-foreground">This page is unavailable.</p>
      <Link to="/">Return to Auth360</Link>
    </main>
  ),
  errorComponent: () => (
    <main className="mx-auto max-w-xl px-6 py-20" role="alert">
      <h1 className="text-3xl font-semibold">Unable to Load This Page</h1>
      <p className="my-4 text-muted-foreground">
        You may not have access, or the service may be unavailable. Try again or sign in to
        continue.
      </p>
      <Button className="mr-4" variant="outline" onClick={() => window.location.reload()}>
        Try Again
      </Button>
      <a href="/auth/start?return_to=%2Fconsole">Sign In</a>
    </main>
  ),
});
