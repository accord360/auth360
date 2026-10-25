import type { ReactNode } from "react";
import { Avatar as AvatarPrimitive } from "radix-ui";
import { LogOut } from "lucide-react";
import { Button } from "./button";
/** Shared presentation only; the host owns account resolution and native logout. */
export function SidebarAccount({
  name,
  accountHref,
  signOutHref,
  children,
}: {
  name: string;
  accountHref: string;
  signOutHref: string;
  children?: ReactNode;
}) {
  const initials =
    name
      .trim()
      .split(/\s+/)
      .slice(0, 2)
      .map((part) => Array.from(part)[0])
      .join("")
      .toUpperCase() || "?";
  return (
    <div className="sidebar-account">
      <div className="sidebar-account-row">
        <a className="sidebar-account-profile" href={accountHref} title={name}>
          <AvatarPrimitive.Root className="account-avatar" aria-hidden="true">
            <AvatarPrimitive.Fallback>{initials}</AvatarPrimitive.Fallback>
          </AvatarPrimitive.Root>
          <span className="min-w-0 truncate">
            {name}
            <small>Account &amp; security</small>
          </span>
        </a>
        <Button asChild variant="ghost" size="icon" className="sidebar-signout">
          <a href={signOutHref} aria-label="Sign out" title="Sign out">
            <LogOut size={17} aria-hidden="true" />
          </a>
        </Button>
      </div>
      {children}
    </div>
  );
}
