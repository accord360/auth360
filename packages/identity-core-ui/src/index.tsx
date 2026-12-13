import { AuthMark } from "./components/auth-mark";
import { useUIStrings } from "./lib/ui-text";
export { UIStrings } from "./lib/ui-text";
import type { ReactNode } from "react";
import { ResizablePanelGroup, ResizablePanel, ResizableHandle } from "./components/resizable";
import { Dialog } from "radix-ui";
import { X, Menu, ChevronRight } from "lucide-react";

/** A transport-free shell shared by independently authenticated product apps. */
export function ConsoleShell({
  sidebar,
  brandHref,
  brandIcon = "/favicon.svg",
  breadcrumb,
  headerActions,
  children,
  audience = "Management console",
  productName = "Identity",
}: {
  headerActions?: ReactNode;
  audience?: string;
  productName?: string;
  sidebar: ReactNode;
  brandHref: string;
  brandIcon?: string;
  breadcrumb: ReactNode;
  children: ReactNode;
}) {
  const ui = useUIStrings();
  return (
    <div className="console-shell a360-dashboard">
      <a className="skip-link" href="#main-content">
        {ui("Skip to content")}
      </a>
      <ResizablePanelGroup orientation="horizontal" className="console-panels">
        <ResizablePanel
          id="navigation"
          groupResizeBehavior="preserve-pixel-size"
          defaultSize={240}
          minSize={220}
          maxSize={360}
          className="console-sidebar-panel"
        >
          <aside className="console-sidebar">
            <a href={brandHref} className="console-brand">
              <AuthMark src={brandIcon} size={37} />
              <span>
                Auth360<small>{productName}</small>
                <small>{ui("An Accord360 product")}</small>
              </span>
            </a>
            {sidebar}
          </aside>
        </ResizablePanel>
        <ResizableHandle className="console-resize-handle" aria-label={ui("Resize sidebar")} />
        <ResizablePanel id="workspace" minSize={320} className="console-workspace-panel">
          <div className="console-workspace">
            <header className="console-topbar">
              <div className="mobile-navigation">
                <Dialog.Root>
                  <Dialog.Trigger aria-label={ui("Open navigation")} className="icon-button">
                    <Menu size={20} />
                  </Dialog.Trigger>
                  <Dialog.Portal>
                    <Dialog.Overlay className="console-overlay" />
                    <Dialog.Content className="console-mobile-menu">
                      <Dialog.Title className="font-semibold mb-5 flex items-center gap-2">
                        <AuthMark src={brandIcon} size={28} />
                        {productName}
                      </Dialog.Title>
                      <Dialog.Description className="sr-only">
                        Navigate your identity workspace.
                      </Dialog.Description>
                      <Dialog.Close className="dialog-close" aria-label={ui("Close navigation")}>
                        <X size={18} />
                      </Dialog.Close>
                      {sidebar}
                    </Dialog.Content>
                  </Dialog.Portal>
                </Dialog.Root>
              </div>
              <span className="topbar-product">{productName}</span>
              <ChevronRight size={14} />
              <div className="topbar-breadcrumb">{breadcrumb}</div>
              <div className="topbar-actions">
                <span className="topbar-label">{audience}</span>
                {headerActions}
              </div>
            </header>
            <main id="main-content" className="console-main" tabIndex={-1}>
              {children}
            </main>
            <footer className="console-footer">
              Auth360 <span>{ui("An Accord360 product")}</span>
            </footer>
          </div>
        </ResizablePanel>
      </ResizablePanelGroup>
    </div>
  );
}
/** A semantic status indicator: meaning is conveyed by text as well as color. */
export function StatusBadge({ value }: { value: string }) {
  const ui = useUIStrings();
  const tone = ["active", "enabled", "open", "verified"].includes(value)
    ? "success"
    : ["suspended", "disabled", "retired", "revoked"].includes(value)
      ? "danger"
      : "neutral";
  return (
    <span className={`status-badge status-${tone}`}>
      <span aria-hidden="true" />
      {ui(value === "invite_only" ? "Invitation only" : value.replaceAll("_", " "))}
    </span>
  );
}
/** Consistent section hierarchy without owning data fetching or authorization. */
export function Panel({
  title,
  description,
  children,
  action,
}: {
  title: string;
  description?: string;
  children: ReactNode;
  action?: ReactNode;
}) {
  return (
    <section className="console-panel">
      <div className="panel-heading">
        <div>
          <h2>{title}</h2>
          {description && <p>{description}</p>}
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}
/** Radix handles focus containment/restoration and Escape dismissal. */
export function ActionDialog({
  label,
  description,
  children,
  open,
  onOpenChange,
  destructive = false,
}: {
  label: string;
  description: string;
  children: ReactNode;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  destructive?: boolean;
}) {
  const ui = useUIStrings();
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Trigger className={`console-button ${destructive ? "danger-button" : ""}`}>
        {label}
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="console-overlay" />
        <Dialog.Content className="console-dialog">
          <Dialog.Title className="text-xl font-semibold pr-7">{label}</Dialog.Title>
          <Dialog.Description className="text-sm text-muted-foreground mt-2">
            {description}
          </Dialog.Description>
          <Dialog.Close className="dialog-close" aria-label={ui("Close dialog")}>
            <X size={18} />
          </Dialog.Close>
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export * from "./components/button";
export * from "./components/field";
export * from "./components/input";
export * from "./components/textarea";

export { SecretInput, secretVisibilityScript } from "./components/secret-input";

export { CopyValue } from "./components/copy-value";

/** Native submit button using official, unmodified Google artwork for Google providers. */
export function ProviderSignInButton({ kind, name }: { kind: string; name: string }) {
  const ui = useUIStrings();
  if (kind !== "google")
    return (
      <button type="submit" className="provider-signin">
        {ui("Continue with")} {name}
      </button>
    );
  return (
    <button type="submit" className="google-signin" aria-label={ui("Sign in with Google")}>
      <img
        className="google-signin-light"
        src="/providers/google-signin-light.png"
        alt=""
        width="180"
        height="40"
      />
      <img
        className="google-signin-dark"
        src="/providers/google-signin-dark.png"
        alt=""
        width="180"
        height="40"
      />
    </button>
  );
}
