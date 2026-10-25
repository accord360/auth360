import { PlatformShell } from "../features/platform-shell";
import { useMatches, useRouterState } from "@tanstack/react-router";
import { MotionConfig } from "motion/react";
import { HeadContent, Outlet, Scripts, createRootRoute } from "@tanstack/react-router";
import css from "../styles/app.css?url";
import { getAppearance, getMe } from "../server/platform.functions";
export const Route = createRootRoute({
  loader: async ({ location }) => {
    const [appearance, me] = await Promise.all([
      getAppearance(),
      location.pathname.startsWith("/workspaces")
        ? getMe({
            data: {
              after:
                location.pathname.replace(/\/$/, "") === "/workspaces"
                  ? (new URLSearchParams(location.searchStr).get("after") ?? undefined)
                  : undefined,
            },
          })
        : Promise.resolve(null),
    ]);
    return { appearance, me };
  },
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "Auth360 Platform" },
    ],
    links: [
      { rel: "stylesheet", href: css },
      { rel: "icon", type: "image/svg+xml", href: "/favicon.svg" },
    ],
  }),
  shellComponent: Document,
  component: PlatformOutlet,
  errorComponent: () => (
    <main className="p-10">
      <h1>Unable to load this page</h1>
      <a href="/">Return home</a>
    </main>
  ),
  notFoundComponent: () => (
    <main className="p-10">
      <h1>Page unavailable</h1>
      <a href="/">Return home</a>
    </main>
  ),
});

function Document({ children }: { children: React.ReactNode }) {
  const appearance = Route.useLoaderData()?.appearance ?? {
    mode: "light" as const,
    palette: "emerald" as const,
  };
  return (
    <html
      lang="en"
      className="platform-document"
      data-theme={appearance.mode}
      data-palette={appearance.palette}
      suppressHydrationWarning
    >
      <head>
        <HeadContent />
      </head>
      <body>
        <MotionConfig reducedMotion="user" transition={{ duration: 0.2, ease: "easeOut" }}>
          <div className="platform-viewport">{children}</div>
        </MotionConfig>
        <Scripts />
      </body>
    </html>
  );
}

function PlatformOutlet() {
  const path = useRouterState({ select: (state) => state.location.pathname });
  const matches = useMatches();
  const rootData = Route.useLoaderData();
  if (!path.startsWith("/workspaces")) return <Outlet />;
  const segment = path.split("/")[2];
  const workspaceId = segment === "guide" ? undefined : segment;
  const data = matches
    .map(
      (match) =>
        match.loaderData as
          | { workspace?: { id?: string; name?: string; role?: string } }
          | undefined,
    )
    .find(
      (data) =>
        data?.workspace && typeof data.workspace === "object" && data.workspace.id === workspaceId,
    );
  return (
    <PlatformShell
      workspaces={rootData.me?.workspaces ?? []}
      workspaceListIncomplete={!!rootData.me?.nextCursor || !!rootData.me?.unavailable}
      workspaceId={workspaceId}
      role={data?.workspace?.role}
      title={data?.workspace?.name ?? (workspaceId ? "Workspace" : "All workspaces")}
    >
      <Outlet />
    </PlatformShell>
  );
}
