import type { ReactNode } from "react";
import { useState } from "react";
import { flushSync } from "react-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useLocation, useMatches, useParams } from "@tanstack/react-router";
import {
  Blocks,
  ChevronDown,
  CircleUserRound,
  FolderKey,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Shield,
  Users,
} from "lucide-react";
import { getConsole, selectTenant } from "@/server/console.functions";
import { getTenant } from "@/server/realm.functions";
import { consoleLocation, type ConsoleCrumb } from "@/lib/console-location";
import { cn } from "@/lib/utils";
import { ConsoleBreadcrumb } from "./console-breadcrumb";
import { Button } from "./ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "./ui/select";
import { ThemeControls } from "./theme-controls";
import { Field, FieldLabel, FieldError, FieldDescription } from "./ui/field";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "./ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "./ui/dropdown-menu";

export type ConsoleData = Awaited<ReturnType<typeof getConsole>>;

export function ConsoleShell({
  data,
  children,
  breadcrumbs,
}: {
  data: ConsoleData;
  children: ReactNode;
  breadcrumbs?: ConsoleCrumb[];
}) {
  const queryClient = useQueryClient();
  const params = useParams({ strict: false });
  const pathname = useLocation({ select: (location) => location.pathname });
  const matches = useMatches();
  const current = matches.at(-1);
  const realmId = params.realmId ?? data.realmId;
  const tenantId = data.mode === "management" ? params.tenantId : undefined;
  const realmBase = realmId
    ? data.mode === "management"
      ? tenantId
        ? `/tenants/${tenantId}/realms/${realmId}`
        : undefined
      : `/realm/${realmId}`
    : undefined;
  const [error, setError] = useState<string | null>(null);
  const [switching, setSwitching] = useState(false);
  const location =
    breadcrumbs ??
    consoleLocation({
      mode: data.mode,
      params,
      routeId: current?.routeId ?? "/console",
      loaderData: current?.loaderData,
      tenants: data.tenants,
    });
  const navigateContext = async (href: string, nextTenant?: string) => {
    flushSync(() => {
      setSwitching(true);
      setError(null);
    });
    try {
      await queryClient.cancelQueries();
      if (nextTenant) await selectTenant({ data: { tenantId: nextTenant } });
      queryClient.clear();
      window.location.assign(href);
    } catch {
      setError("Unable to change context. Try again.");
      setSwitching(false);
    }
  };
  const navigation = (id: string) => (
    <nav aria-label="Console" className="flex h-full flex-col gap-6 p-4 text-sm">
      <div className="space-y-4 border-b pb-5">
        <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
          {data.mode === "management" ? "Management" : "Standalone"}
        </p>
        {data.mode === "management" && data.tenants.length > 0 && (
          <Field data-invalid={Boolean(error)}>
            <FieldLabel htmlFor={`${id}-tenant`}>Active Tenant</FieldLabel>
            <Select
              value={tenantId ?? data.selectedTenantId}
              disabled={switching}
              onValueChange={(next) => void navigateContext(`/tenants/${next}`, next)}
            >
              <SelectTrigger
                id={`${id}-tenant`}
                aria-invalid={Boolean(error)}
                aria-describedby={error ? `${id}-error` : undefined}
                className="w-full"
              >
                <SelectValue placeholder="Select a Tenant" />
              </SelectTrigger>
              <SelectContent>
                {data.tenants.map((tenant) => (
                  <SelectItem key={tenant.tenant_id} value={tenant.tenant_id}>
                    {tenant.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <FieldError id={`${id}-error`}>{error}</FieldError>
          </Field>
        )}
        {data.mode === "management" && tenantId && params.realmId && (
          <RealmSelector
            id={`${id}-realm`}
            tenantId={tenantId}
            realmId={params.realmId}
            disabled={switching}
            onSelect={(next) => navigateContext(`/tenants/${tenantId}/realms/${next}`)}
          />
        )}
        {data.mode === "standalone" && error && (
          <p role="alert" className="text-destructive">
            {error}
          </p>
        )}
      </div>
      <div className="space-y-1">
        <NavigationLink href="/console" current={pathname} icon={LayoutDashboard}>
          Overview
        </NavigationLink>
        {data.mode === "management" ? (
          <NavigationLink href="/tenants" current={pathname} icon={Blocks} exact>
            Tenants
          </NavigationLink>
        ) : (
          <NavigationLink href={`/realm/${data.realmId}`} current={pathname} icon={Globe} exact>
            Realm Overview
          </NavigationLink>
        )}
      </div>
      {tenantId && (
        <section className="space-y-2" aria-label="Management">
          <h2 className="px-3 text-xs font-medium uppercase tracking-wider text-muted-foreground">
            Management
          </h2>
          <NavigationLink
            href={`/tenants/${tenantId}`}
            current={pathname}
            icon={LayoutDashboard}
            exact
          >
            Tenant Overview
          </NavigationLink>
          <NavigationLink href={`/tenants/${tenantId}/users`} current={pathname} icon={Users}>
            Management Users
          </NavigationLink>
          <NavigationLink href={`/tenants/${tenantId}/groups`} current={pathname} icon={Network}>
            Management Groups
          </NavigationLink>
          <NavigationLink
            href={`/tenants/${tenantId}/resource-sets`}
            current={pathname}
            icon={FolderKey}
          >
            Resource Sets and Roles
          </NavigationLink>
        </section>
      )}
      {realmBase && (
        <section className="space-y-2" aria-label="Realm">
          <h2 className="px-3 text-xs font-medium uppercase tracking-wider text-muted-foreground">
            Realm
          </h2>
          {data.mode === "management" && (
            <NavigationLink href={realmBase} current={pathname} icon={Globe} exact>
              Realm Overview
            </NavigationLink>
          )}
          <NavigationLink href={`${realmBase}/resources`} current={pathname} icon={Blocks}>
            Resource Servers
          </NavigationLink>
          <NavigationLink href={`${realmBase}/clients`} current={pathname} icon={KeyRound}>
            OAuth Clients
          </NavigationLink>
          <NavigationLink href={`${realmBase}/users`} current={pathname} icon={CircleUserRound}>
            Realm Users
          </NavigationLink>
          <NavigationLink href={`${realmBase}/groups`} current={pathname} icon={Users}>
            Realm Groups
          </NavigationLink>
          <NavigationLink href={`${realmBase}/roles`} current={pathname} icon={Shield}>
            Realm Roles
          </NavigationLink>
        </section>
      )}
      <div className="mt-auto border-t px-3 pt-4 text-xs leading-relaxed text-muted-foreground">
        Management authority and application identities remain separate.
      </div>
    </nav>
  );
  return (
    <div className="min-h-screen w-full bg-background">
      <a
        href="#console-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-card focus:p-3"
      >
        Skip to Content
      </a>
      <header className="sticky top-0 z-30 flex min-h-18 flex-wrap items-center gap-3 border-b bg-card px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3 md:w-56 md:shrink-0">
          <Dialog>
            <DialogTrigger asChild>
              <Button
                variant="ghost"
                size="icon"
                className="md:hidden"
                aria-label="Open Navigation"
              >
                <Menu />
              </Button>
            </DialogTrigger>
            <DialogContent className="inset-y-0 left-0 top-0 h-dvh w-72 max-w-[calc(100%-2rem)] translate-x-0 translate-y-0 overflow-y-auto rounded-none p-0 sm:max-w-72">
              <DialogHeader className="px-4 pt-5 text-left">
                <DialogTitle>Auth360 Navigation</DialogTitle>
                <DialogDescription>Choose a context or resource.</DialogDescription>
              </DialogHeader>
              {navigation("mobile")}
            </DialogContent>
          </Dialog>
          <a href="/console" className="flex items-center gap-3 font-bold">
            <img src="/lock.png" alt="" width="30" height="30" />
            Auth360
          </a>
        </div>
        <div className="ml-auto flex min-w-0 items-center gap-2 sm:gap-4">
          <ThemeControls />
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" className="max-w-52" aria-label="Account Menu">
                <CircleUserRound />
                <span className="hidden truncate sm:inline">
                  {data.identity.identifier ?? data.identity.displayName}
                </span>
                <ChevronDown />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuLabel>
                <span className="block break-all">{data.identity.displayName}</span>
                <span className="block max-w-64 break-all font-normal">
                  {data.identity.identifier}
                </span>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem asChild>
                <a href="/logout">
                  <LogOut />
                  Log Out
                </a>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
        <div
          className="flex w-full min-w-0 justify-end border-t pt-2 text-right"
          data-console-location
        >
          <ConsoleBreadcrumb items={location} />
        </div>
      </header>
      <div className="flex w-full items-start">
        <aside className="sticky top-28 hidden h-[calc(100dvh-7rem)] w-64 shrink-0 overflow-y-auto border-r bg-card md:block">
          {navigation("desktop")}
        </aside>
        <main
          id="console-content"
          className="min-w-0 flex-1 space-y-6 px-4 py-6 sm:px-6 lg:px-8"
          aria-busy={switching}
        >
          {switching ? <p role="status">Changing context…</p> : children}
        </main>
      </div>
    </div>
  );
}

function NavigationLink({
  href,
  current,
  icon: Icon,
  children,
  exact = false,
}: {
  href: string;
  current: string;
  icon: typeof LayoutDashboard;
  children: ReactNode;
  exact?: boolean;
}) {
  const active = current.replace(/\/$/, "") === href || (!exact && current.startsWith(`${href}/`));
  return (
    <a
      href={href}
      aria-current={active ? "page" : undefined}
      className={cn(
        "flex items-center gap-3 rounded-lg px-3 py-2.5 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground",
        active && "bg-accent font-medium text-accent-foreground",
      )}
    >
      <Icon className="size-4 shrink-0" />
      {children}
    </a>
  );
}

function RealmSelector({
  id,
  tenantId,
  realmId,
  disabled,
  onSelect,
}: {
  id: string;
  tenantId: string;
  realmId: string;
  disabled: boolean;
  onSelect: (realmId: string) => Promise<void>;
}) {
  const choices = useQuery({
    queryKey: ["realm-choices", tenantId],
    queryFn: () => getTenant({ data: { tenantId } }),
    enabled: !disabled,
  });
  const realms = choices.data?.realms ?? [];
  return (
    <Field>
      <FieldLabel htmlFor={id}>Active Realm</FieldLabel>
      <Select
        value={realmId}
        disabled={disabled || !choices.data?.canListRealms}
        onValueChange={(next) => {
          if (realms.some((realm) => realm.id === next)) void onSelect(next);
        }}
      >
        <SelectTrigger id={id} className="w-full">
          <SelectValue placeholder="Choose a Realm" />
        </SelectTrigger>
        <SelectContent>
          {!realms.some((realm) => realm.id === realmId) && (
            <SelectItem value={realmId}>{realmId}</SelectItem>
          )}
          {realms.map((realm) => (
            <SelectItem key={realm.id} value={realm.id}>
              {realm.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {choices.isError && (
        <FieldDescription>
          Realm choices are temporarily unavailable. Reload to try again.
        </FieldDescription>
      )}
    </Field>
  );
}
