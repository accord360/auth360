import { SignOutDialog } from "./sign-out-dialog";
import { WorkspaceSelector } from "./workspace-selector";
import type { Workspace } from "../server/platform.server";
import { useRouterState } from "@tanstack/react-router";
import {
  BookOpen,
  Layers,
  Server,
  Plus,
  Settings,
  Activity,
  UsersRound,
  type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { ConsoleShell } from "@auth360/identity-core-ui";
import { SidebarAccount } from "@auth360/identity-core-ui/components/sidebar-account";
import { PlatformAppearance } from "./appearance";
export function PlatformNavigation({
  workspaceId,
  role,
  workspaces,
  title,
  workspaceListIncomplete,
}: {
  workspaceId?: string;
  role?: string;
  workspaces: Workspace[];
  title: string;
  workspaceListIncomplete: boolean;
}) {
  const path = useRouterState({ select: (state) => state.location.pathname });
  function link(href: string, label: string, Icon: LucideIcon) {
    return (
      <a
        href={href}
        aria-current={path === href ? "page" : undefined}
        className={`flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors hover:bg-muted ${path === href ? "bg-primary/10 text-primary font-medium" : "text-muted-foreground"}`}
      >
        <Icon size={17} aria-hidden="true" />
        {label}
      </a>
    );
  }
  return (
    <>
      <WorkspaceSelector
        workspaces={workspaces}
        currentId={workspaceId}
        currentName={title}
        incomplete={workspaceListIncomplete}
      />
      <nav className="space-y-5 p-3" aria-label="Platform navigation">
        <section>
          <h2 className="px-3 mb-2 text-xs font-medium uppercase tracking-wider text-muted-foreground">
            Platform
          </h2>
          {link("/workspaces", "All workspaces", Layers)}
          {link("/workspaces/guide", "Getting started", BookOpen)}
        </section>
        <section>
          <h2 className="px-3 mb-2 text-xs font-medium uppercase tracking-wider text-muted-foreground">
            Products
          </h2>
          {workspaceId ? (
            link(`/workspaces/${workspaceId}`, "Customer Identity", Server)
          ) : (
            <p className="px-3 py-2 text-sm text-muted-foreground">
              Choose a workspace to manage products
            </p>
          )}
          <div className="flex items-center gap-3 px-3 py-2 text-sm text-muted-foreground">
            <UsersRound size={17} aria-hidden="true" />
            <span>
              Workforce Identity<span className="block text-xs">Coming soon</span>
            </span>
          </div>
        </section>
        {workspaceId && (
          <section>
            <h2 className="px-3 mb-2 text-xs font-medium uppercase tracking-wider text-muted-foreground">
              Workspace
            </h2>
            {["owner", "admin", "developer"].includes(role ?? "") &&
              link(`/workspaces/${workspaceId}/new`, "Create server", Plus)}
            {["owner", "admin"].includes(role ?? "") &&
              link(`/workspaces/${workspaceId}/settings`, "Members and settings", Settings)}
            {role &&
              role !== "viewer" &&
              link(`/workspaces/${workspaceId}/reports`, "Activity and reports", Activity)}
          </section>
        )}
      </nav>
      <SidebarAccount
        name="Platform account"
        accountHref="/workspaces"
        subtitle="Workspace overview"
        signOutHref="/auth/logout"
        signOutControl={<SignOutDialog icon />}
      />
    </>
  );
}
export function PlatformShell({
  children,
  workspaceId,
  role,
  title = "All workspaces",
  workspaces = [],
  workspaceListIncomplete = false,
}: {
  children: ReactNode;
  workspaces?: Workspace[];
  workspaceListIncomplete?: boolean;
  workspaceId?: string;
  role?: string;
  title?: string;
}) {
  return (
    <ConsoleShell
      brandHref="/workspaces"
      productName="Auth360"
      audience="Platform workspace"
      breadcrumb={title}
      headerActions={<PlatformAppearance />}
      sidebar={
        <PlatformNavigation
          workspaceId={workspaceId}
          role={role}
          title={title}
          workspaces={workspaces}
          workspaceListIncomplete={workspaceListIncomplete}
        />
      }
    >
      {children}
    </ConsoleShell>
  );
}
