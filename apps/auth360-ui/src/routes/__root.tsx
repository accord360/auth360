import { favicon } from "@auth360/identity-core-ui/lib/theme";
import { msg, translateKnown, currentLocale } from "@auth360/ui-localization";
import { UIStrings } from "@auth360/identity-core-ui";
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
  head: ({ loaderData }) => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: msg("auth360Platform") },
    ],
    links: [
      { rel: "stylesheet", href: css },
      {
        rel: "icon",
        type: "image/svg+xml",
        href: favicon(loaderData?.appearance.mode),
      },
    ],
  }),
  shellComponent: Document,
  component: PlatformOutlet,
  errorComponent: () => (
    <main className="p-10">
      <h1>{msg("unableToLoadPage")}</h1>
      <a href="/">{msg("returnHome")}</a>
    </main>
  ),
  notFoundComponent: () => (
    <main className="p-10">
      <h1>{msg("pageUnavailable")}</h1>
      <a href="/">{msg("returnHome")}</a>
    </main>
  ),
});

function Document({ children }: { children: React.ReactNode }) {
  const appearance = Route.useLoaderData()?.appearance ?? {
    mode: "light" as const,
    palette: "accord360" as const,
  };
  return (
    <html
      lang={currentLocale()}
      className="platform-document"
      data-theme={appearance.mode}
      data-palette={appearance.palette}
      suppressHydrationWarning
    >
      <head>
        <HeadContent />
      </head>
      <body>
        <UIStrings translate={translateKnown}>
          <MotionConfig reducedMotion="user" transition={{ duration: 0.2, ease: "easeOut" }}>
            <div className="platform-viewport">{children}</div>
          </MotionConfig>
          <Scripts />
        </UIStrings>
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
      title={data?.workspace?.name ?? (workspaceId ? msg("workspace") : msg("allWorkspaces"))}
    >
      <Outlet />
    </PlatformShell>
  );
}
