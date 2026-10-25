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
        All workspaces
      </a>
      {workspace && (
        <a className="block" href={`/workspaces/${workspace}`}>
          Customer Identity
        </a>
      )}
      <p className="text-muted-foreground">Workforce Identity · Coming soon</p>
      <form method="post" action="/auth/logout">
        <button className="rounded border px-3 py-2">Sign out</button>
      </form>
    </nav>
  );
  return (
    <div className="native-platform-shell">
      <aside className="native-platform-sidebar">
        <a href="/workspaces" className="console-brand">
          <ShieldCheck className="text-primary" />
          <span>
            Auth360<small>Platform</small>
          </span>
        </a>
        {navigation}
      </aside>
      <div className="native-platform-workspace">
        <header className="console-topbar">
          <details className="native-platform-menu">
            <summary className="cursor-pointer">Navigation</summary>
            {navigation}
          </details>
          <span>Auth360 platform</span>
        </header>
        <main id="main-content" className="overflow-y-auto p-6">
          <div className="mx-auto max-w-2xl">{children}</div>
        </main>
      </div>
    </div>
  );
}
