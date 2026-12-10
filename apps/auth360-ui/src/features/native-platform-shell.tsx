import { msg } from "@auth360/ui-localization";
import type { ReactNode } from "react";
import { ShieldCheck } from "lucide-react";
/** Static shell for credential-bearing documents: no hydration or client state. */
export function NativePlatformShell({
  children,
  workspace,
}: {
  children: ReactNode;
  workspace?: string;
}) {
  const navigation = (
    <nav className="space-y-4 p-5 text-sm">
      <a className="block" href="/workspaces">
        {msg("allWorkspaces")}
      </a>
      {workspace && (
        <a className="block" href={`/workspaces/${workspace}`}>
          {msg("customerIdentity")}
        </a>
      )}
      <p className="text-muted-foreground">{msg("workforceIdentityComingSoon")}</p>
      <form method="post" action="/auth/logout">
        <button className="rounded border px-3 py-2">{msg("signOut")}</button>
      </form>
    </nav>
  );
  return (
    <div className="native-platform-shell">
      <aside className="native-platform-sidebar">
        <a href="/workspaces" className="console-brand">
          <ShieldCheck className="text-primary" />
          <span>
            Auth360<small>{msg("platform")}</small>
          </span>
        </a>
        {navigation}
      </aside>
      <div className="native-platform-workspace">
        <header className="console-topbar">
          <details className="native-platform-menu">
            <summary className="cursor-pointer">{msg("navigation")}</summary>
            {navigation}
          </details>
          <span>{msg("inlineAuth360Platform")}</span>
        </header>
        <main id="main-content" className="overflow-y-auto p-6">
          <div className="mx-auto max-w-2xl">{children}</div>
        </main>
      </div>
    </div>
  );
}
