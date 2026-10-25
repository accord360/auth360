import { NotificationBell } from "./notification-center";
import type { CSSProperties, ReactNode } from "react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useLocation, useMatches, useParams, useRouter } from "@tanstack/react-router";
import {
  Settings,
  ScrollText,
  Blocks,
  ChevronDown,
  CircleUserRound,
  FolderKey,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Shield,
  Users,
} from "lucide-react";
import { getConsole, getConsoleRealmChoices, selectTenant } from "@/server/console.functions";
import { consoleLocation, type ConsoleCrumb } from "@/lib/console-location";
import { cn } from "@auth360/identity-core-ui/lib/utils";
import { useConsoleStore } from "@/stores/console-store";
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogCancel,
  AlertDialogAction,
} from "@auth360/identity-core-ui/components/alert-dialog";
import { ScrollArea } from "@auth360/identity-core-ui/components/scroll-area";
import { ConsoleBreadcrumb } from "@auth360/identity-core-ui/components/console-breadcrumb";
import { Button } from "@auth360/identity-core-ui/components/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@auth360/identity-core-ui/components/select";
import { ThemeControls } from "./theme-controls";
import {
  Field,
  FieldLabel,
  FieldError,
  FieldDescription,
} from "@auth360/identity-core-ui/components/field";
import {
  Sidebar,
  SidebarProvider,
  SidebarHeader,
  SidebarContent,
  SidebarFooter,
  SidebarInset,
  SidebarTrigger,
} from "@auth360/identity-core-ui/components/sidebar";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@auth360/identity-core-ui/components/dropdown-menu";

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
  const sidebarWidth = useConsoleStore((state) => state.sidebarWidth);
  const resizeSidebar = useConsoleStore((state) => state.setSidebarWidth);
  const sidebarOpen = useConsoleStore((state) => state.sidebarOpen);
  const setSidebarOpen = useConsoleStore((state) => state.setSidebarOpen);
  const queryClient = useQueryClient();
  const params = useParams({ strict: false });
  const pathname = useLocation({ select: (location) => location.pathname });
  const matches = useMatches();
  const current = matches.at(-1);
  const tenantId = data.mode === "management" ? params.tenantId : undefined;
  const selectorTenantId = tenantId ?? data.selectedTenantId ?? data.tenants[0]?.tenant_id;
  const realmPreferenceKey = `auth360-active-realm:${data.identity.userId}:${selectorTenantId ?? "none"}`;
  const rememberedId = useConsoleStore((state) => state.activeRealms[realmPreferenceKey]);
  const rememberRealm = useConsoleStore((state) => state.rememberRealm);
  const preferencesReady = useConsoleStore((state) => state.preferencesReady);
  useEffect(() => {
    const selected = params.realmId ?? (!preferencesReady ? data.activeRealm?.id : undefined);
    if (data.mode === "management" && selectorTenantId && selected)
      rememberRealm(realmPreferenceKey, selected);
  }, [
    data.mode,
    selectorTenantId,
    realmPreferenceKey,
    params.realmId,
    data.activeRealm?.id,
    preferencesReady,
    rememberRealm,
  ]);
  const realmChoices = useQuery({
    queryKey: ["realm-choices", selectorTenantId],
    queryFn: () => getConsoleRealmChoices({ data: { tenantId: selectorTenantId! } }),
    initialData: data.realmChoices?.tenantId === selectorTenantId ? data.realmChoices : undefined,
    enabled: data.mode === "management" && Boolean(selectorTenantId),
  });
  const retainedRealmId = realmChoices.data?.realms.some((realm) => realm.id === rememberedId)
    ? rememberedId
    : undefined;
  const realmId = params.realmId ?? data.realmId ?? retainedRealmId ?? data.activeRealm?.id;
  const realmBase = realmId
    ? data.mode === "management"
      ? selectorTenantId
        ? `/tenants/${selectorTenantId}/realms/${realmId}`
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
  const unsavedChanges = useConsoleStore((state) => state.unsavedChanges);
  const [pendingContext, setPendingContext] = useState<{ href: string; tenant?: string } | null>(
    null,
  );
  const performContextNavigation = async (href: string, nextTenant?: string) => {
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
  const navigateContext = async (href: string, nextTenant?: string) => {
    if (unsavedChanges?.()) {
      setPendingContext({ href, tenant: nextTenant });
      return;
    }
    await performContextNavigation(href, nextTenant);
  };
  const navigation = (id: string) => (
    <nav
      aria-label="Console"
      data-console-navigation
      className="flex min-h-0 min-w-0 flex-1 flex-col p-4 text-sm"
    >
      <div data-console-selectors className="shrink-0 space-y-3 border-b pb-4 mb-4">
        <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
          {data.mode === "management" ? "Management" : "Standalone"}
        </p>
        {data.mode === "management" && (
          <Field data-invalid={Boolean(error)}>
            <FieldLabel htmlFor={`${id}-tenant`}>Active Tenant</FieldLabel>
            <Select
              value={selectorTenantId}
              disabled={switching || data.tenants.length === 0}
              onValueChange={(next) => void navigateContext(`/tenants/${next}`, next)}
            >
              <SelectTrigger
                id={`${id}-tenant`}
                aria-invalid={Boolean(error)}
                aria-describedby={error ? `${id}-error` : undefined}
                className="w-full min-w-0 [&_[data-slot=select-value]]:truncate"
              >
                <SelectValue placeholder="Select a Tenant">
                  {data.tenants.find((tenant) => tenant.tenant_id === selectorTenantId)?.name ??
                    "Select a Tenant"}
                </SelectValue>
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
        {data.mode === "management" && (
          <RealmSelector
            id={`${id}-realm`}
            tenantId={selectorTenantId}
            realmId={realmId}
            initialChoices={data.realmChoices}
            activeRealm={data.activeRealm}
            disabled={switching}
            onSelect={(next) => navigateContext(`/tenants/${selectorTenantId}/realms/${next}`)}
          />
        )}
        {data.mode === "standalone" && error && (
          <p role="alert" className="text-destructive">
            {error}
          </p>
        )}
      </div>
      <SidebarContent className="min-w-0 overflow-hidden">
        <NavigationScrollArea
          key={`${data.identity.userId}:${selectorTenantId ?? "none"}:${realmId ?? "none"}:${id}`}
          context={`${data.identity.userId}:${selectorTenantId ?? "none"}:${realmId ?? "none"}:${id}`}
          className="min-h-0 min-w-0 flex-1 pr-2 [&_[data-radix-scroll-area-viewport]>div]:!block [&_[data-slot=scroll-area-scrollbar]]:w-1 [&_[data-slot=scroll-area-scrollbar]]:border-0"
        >
          <div className="space-y-6 pb-4">
            <div className="space-y-1">
              <NavigationLink href="/console" current={pathname} icon={LayoutDashboard}>
                Overview
              </NavigationLink>
              {data.mode === "management" ? (
                <NavigationLink href="/tenants" current={pathname} icon={Blocks} exact>
                  Tenants
                </NavigationLink>
              ) : (
                <NavigationLink
                  href={`/realm/${data.realmId}`}
                  current={pathname}
                  icon={Globe}
                  exact
                >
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
                <NavigationLink
                  href={`/tenants/${tenantId}/realms`}
                  current={
                    pathname === `/tenants/${tenantId}/realms/new`
                      ? `/tenants/${tenantId}/realms`
                      : pathname
                  }
                  icon={Globe}
                  exact
                >
                  Realms
                </NavigationLink>
                <NavigationLink
                  href={`/tenants/${tenantId}/users`}
                  current={pathname}
                  icon={CircleUserRound}
                >
                  Management Users
                </NavigationLink>
                <NavigationLink
                  href={`/tenants/${tenantId}/groups`}
                  current={pathname}
                  icon={Users}
                >
                  Management Groups
                </NavigationLink>
                <NavigationLink
                  href={`/tenants/${tenantId}/resource-sets`}
                  current={pathname}
                  icon={FolderKey}
                >
                  Resource Sets
                </NavigationLink>
                <NavigationLink
                  href={`/tenants/${tenantId}/roles`}
                  current={pathname}
                  icon={Shield}
                >
                  Management Roles
                </NavigationLink>
                <NavigationLink
                  href={`/tenants/${tenantId}/audit-logs`}
                  current={pathname}
                  icon={ScrollText}
                >
                  Tenant audit logs
                </NavigationLink>
                <NavigationLink
                  href={`/tenants/${tenantId}/settings`}
                  current={pathname}
                  icon={Settings}
                >
                  Tenant settings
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
                <NavigationLink
                  href={`${realmBase}/login-providers`}
                  current={pathname}
                  icon={KeyRound}
                >
                  Sign-in providers
                </NavigationLink>
                <NavigationLink href={`${realmBase}/resources`} current={pathname} icon={Blocks}>
                  Resource Servers
                </NavigationLink>
                <NavigationLink href={`${realmBase}/clients`} current={pathname} icon={KeyRound}>
                  OAuth Clients
                </NavigationLink>
                <NavigationLink
                  href={`${realmBase}/users`}
                  current={pathname}
                  icon={CircleUserRound}
                >
                  Realm Users
                </NavigationLink>
                <NavigationLink href={`${realmBase}/groups`} current={pathname} icon={Users}>
                  Realm Groups
                </NavigationLink>
                <NavigationLink href={`${realmBase}/roles`} current={pathname} icon={Shield}>
                  Realm Roles
                </NavigationLink>
                <NavigationLink
                  href={`${realmBase}/audit-logs`}
                  current={pathname}
                  icon={ScrollText}
                >
                  Realm audit logs
                </NavigationLink>
                <NavigationLink href={`${realmBase}/settings`} current={pathname} icon={Settings}>
                  Realm settings
                </NavigationLink>
              </section>
            )}
          </div>
        </NavigationScrollArea>
      </SidebarContent>
      <SidebarFooter className="shrink-0 space-y-3 border-t px-0 pt-4" data-console-footer>
        <ThemeControls />
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="outline" className="w-full justify-start" aria-label="Account Menu">
              <CircleUserRound />
              <span className="min-w-0 flex-1 truncate text-left">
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
              <Link to="/account/sessions">My Sessions</Link>
            </DropdownMenuItem>
            <DropdownMenuItem asChild>
              <Link to="/account/notifications">Notifications</Link>
            </DropdownMenuItem>
            <DropdownMenuItem asChild>
              <a href="/account/security">Account security</a>
            </DropdownMenuItem>
            <DropdownMenuItem asChild>
              <a href="/management/login-providers">Management sign-in providers</a>
            </DropdownMenuItem>
            <DropdownMenuItem asChild>
              <a href="/logout">
                <LogOut />
                Log Out
              </a>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarFooter>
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
      <AlertDialog
        open={Boolean(pendingContext)}
        onOpenChange={(open) => {
          if (!open) setPendingContext(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Discard unsaved changes?</AlertDialogTitle>
            <AlertDialogDescription>
              Switching context will discard your current changes.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep Editing</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (pendingContext)
                  void performContextNavigation(pendingContext.href, pendingContext.tenant);
              }}
            >
              Discard Changes
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <SidebarProvider
        open={sidebarOpen}
        onOpenChange={setSidebarOpen}
        style={{ "--sidebar-width": "var(--console-sidebar-width, 16rem)" } as CSSProperties}
        className="[&_[data-slot=sidebar-gap]]:transition-none [&_[data-slot=sidebar-container]]:transition-none"
      >
        <Sidebar variant="inset">
          <SidebarHeader className="h-18 shrink-0 justify-center border-b px-6">
            <a href="/console" className="flex items-center gap-3 font-bold">
              <img src="/lock.png" alt="" width="30" height="30" />
              Auth360
            </a>
          </SidebarHeader>
          {navigation("sidebar")}
          <div
            role="separator"
            aria-label="Resize Sidebar"
            aria-orientation="vertical"
            aria-valuemin={256}
            aria-valuemax={400}
            aria-valuenow={sidebarWidth}
            tabIndex={0}
            className="absolute top-[calc(var(--topbar-height)+0.5rem)] right-0 bottom-2 z-20 hidden w-1 touch-none cursor-col-resize md:block after:absolute after:inset-y-0 after:right-0 after:w-px after:bg-transparent hover:after:bg-border focus-visible:after:bg-ring focus-visible:outline-none"
            onKeyDown={(event) => {
              const next =
                event.key === "ArrowLeft"
                  ? sidebarWidth - 16
                  : event.key === "ArrowRight"
                    ? sidebarWidth + 16
                    : event.key === "Home"
                      ? 256
                      : event.key === "End"
                        ? 400
                        : undefined;
              if (next !== undefined) {
                event.preventDefault();
                resizeSidebar(next);
              }
            }}
            onPointerDown={(event) => {
              if (event.button !== 0) return;
              event.preventDefault();
              event.currentTarget.setPointerCapture(event.pointerId);
            }}
            onPointerMove={(event) => {
              if (event.currentTarget.hasPointerCapture(event.pointerId))
                resizeSidebar(
                  event.clientX -
                    event.currentTarget
                      .closest("[data-slot=sidebar-container]")!
                      .getBoundingClientRect().left,
                );
            }}
            onPointerUp={(event) => {
              if (event.currentTarget.hasPointerCapture(event.pointerId))
                event.currentTarget.releasePointerCapture(event.pointerId);
            }}
          />
        </Sidebar>
        <SidebarInset className="min-w-0">
          <header className="sticky top-0 z-30 flex h-18 shrink-0 items-center gap-3 border-b bg-card px-4 sm:px-6">
            <SidebarTrigger aria-label="Toggle Navigation" />
            <NotificationBell key={data.identity.userId} data={data} />
          </header>
          <div
            id="console-content"
            className="min-w-0 flex-1 space-y-6 px-4 py-6 sm:px-6 lg:px-8"
            aria-busy={switching}
          >
            <div className="flex min-w-0 justify-start text-left" data-console-location>
              <ConsoleBreadcrumb items={location} />
            </div>
            {data.notifications?.items.some((notice) => notice.href === "/account/security") && (
              <p role="status" className="rounded-md border bg-muted p-3">
                Add a password as another way to sign in.{" "}
                <a className="underline" href="/account/security">
                  Set up your password
                </a>
              </p>
            )}
            {switching ? <p role="status">Changing context…</p> : children}
          </div>
        </SidebarInset>
      </SidebarProvider>
    </div>
  );
}

function NavigationScrollArea({
  context,
  children,
  className,
}: {
  context: string;
  children: ReactNode;
  className: string;
}) {
  const router = useRouter();
  const positions = useConsoleStore((state) => state.sidebarScroll);
  const save = useConsoleStore((state) => state.setSidebarScroll);
  const viewport = useRef<HTMLDivElement>(null);
  const top = useRef(positions[context] ?? 0);
  useLayoutEffect(() => {
    const restore = () => {
      if (viewport.current) viewport.current.scrollTop = top.current;
    };
    restore();
    // Run after the router's per-page scroll restoration; navigation belongs to
    // the current identity/context, not to an individual history entry.
    return router.subscribe("onRendered", restore);
  }, [router, context]);
  return (
    <ScrollArea
      className={className}
      viewportProps={{
        ref: viewport,
        style: { overflowAnchor: "none" },
        onScroll: (event) => {
          top.current = event.currentTarget.scrollTop;
          save(context, top.current);
        },
      }}
    >
      {children}
    </ScrollArea>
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
    <Link
      to={href}
      aria-current={active ? "page" : undefined}
      className={cn(
        "flex items-center gap-3 rounded-lg px-3 py-2.5 transition-colors",
        active
          ? "bg-accent font-medium text-accent-foreground hover:bg-accent hover:text-accent-foreground"
          : "text-muted-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground",
      )}
    >
      <Icon className="size-4 shrink-0" />
      {children}
    </Link>
  );
}

function RealmSelector({
  id,
  tenantId,
  realmId,
  disabled,
  onSelect,
  initialChoices,
  activeRealm,
}: {
  id: string;
  tenantId?: string;
  realmId?: string;
  disabled: boolean;
  onSelect: (realmId: string) => Promise<void>;
  initialChoices: ConsoleData["realmChoices"];
  activeRealm: ConsoleData["activeRealm"];
}) {
  const choices = useQuery({
    queryKey: ["realm-choices", tenantId],
    queryFn: () => getConsoleRealmChoices({ data: { tenantId: tenantId! } }),
    initialData: initialChoices?.tenantId === tenantId ? initialChoices : undefined,
    enabled: Boolean(tenantId) && !disabled,
  });
  const realms = choices.data?.realms ?? [];
  return (
    <Field>
      <FieldLabel htmlFor={id}>Active Realm</FieldLabel>
      <Select
        value={realmId}
        disabled={disabled || !tenantId || !choices.data?.canListRealms || realms.length === 0}
        onValueChange={(next) => {
          if (realms.some((realm) => realm.id === next)) void onSelect(next);
        }}
      >
        <SelectTrigger id={id} className="w-full min-w-0 [&_[data-slot=select-value]]:truncate">
          <SelectValue placeholder="Choose a Realm">
            {realms.find((realm) => realm.id === realmId)?.name ??
              (activeRealm && activeRealm.id === realmId ? activeRealm.name : "Choose a Realm")}
          </SelectValue>
        </SelectTrigger>
        <SelectContent>
          {realmId && !realms.some((realm) => realm.id === realmId) && (
            <SelectItem value={realmId}>
              {activeRealm && activeRealm.id === realmId ? activeRealm.name : "Current Realm"}
            </SelectItem>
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
