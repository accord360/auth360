import { ApplicationAuthentication } from "./application-authentication";
import { AuthenticationMethods } from "./authentication-methods";
import { ProviderCatalog } from "./provider-catalog";
import { IntegrationRelationships } from "./integration-relationships";
import { SidebarAccount } from "@auth360/identity-core-ui/components/sidebar-account";
import {
  label,
  text,
  record,
  ActionControl,
  usesActionPage,
  Empty,
  Collection,
  Detail,
} from "./presentation";
import { ProviderSetup } from "./provider-setup";
import { AppearanceControls, DirectorySwitcher } from "./workspace-controls";
import { actionDescription } from "./form";
import { useState, type ReactNode } from "react";
import {
  ArrowUpRight,
  ArrowRight,
  ArrowLeft,
  Building2,
  Bot,
  Plug,
  Users,
  Boxes,
  KeyRound,
  ShieldCheck,
  Settings2,
  LayoutDashboard,
  Fingerprint,
  Network,
  ScrollText,
  Search,
  ChevronDown,
  Check,
  Copy,
  CircleHelp,
  X,
} from "lucide-react";
import {
  CopyValue,
  ConsoleShell,
  Panel,
  StatusBadge,
  Field,
  FieldLabel,
  Input,
  Button,
} from "@auth360/identity-core-ui";
import { EditForm, type Operation, type Submit } from "./form";
import { workflows, destructive } from "./workflows";
import type { Action, Page, Json } from "./models";
export type { Action, Page } from "./models";

const navIcon = (name: string) =>
  ({
    Directories: Boxes,
    Overview: LayoutDashboard,
    Customers: Users,
    Organizations: Building2,
    Applications: Boxes,
    Agents: Bot,
    "Connected apps": Plug,
    "Connected services": Plug,
    "Identity providers": Fingerprint,
    "Authentication methods": KeyRound,
    Groups: Users,
    Roles: ShieldCheck,
    Resources: Network,
    "Scope catalog": ScrollText,
    "Signing keys": KeyRound,
    "Audit log": ScrollText,
    "Access history": ScrollText,
    "Directory settings": Settings2,
    Administrators: ShieldCheck,
    Account: Users,
  })[name] ?? ChevronDown;
const groupFor = (name: string) =>
  ["Directories", "Administrators"].includes(name)
    ? "Deployment"
    : ["Groups", "Roles", "Resources", "Scope catalog"].includes(name)
      ? "Authorization"
      : ["Identity providers", "Authentication methods"].includes(name)
        ? "Authentication"
        : ["Signing keys", "Audit log", "Access history"].includes(name)
          ? "Security"
          : ["Directory settings"].includes(name)
            ? "Configuration"
            : "Directory workspace";

export function ManagementConsole({
  page,
  operations,
  submit,
  refresh,
  content,
  readOnlyShell = false,
  routes = { admin: "/admin", customer: "/identity-directories", native: "/native" },
}: {
  page: Page;
  routes?: { admin: string; customer: string; native: string };
  operations: Record<string, Operation>;
  submit: Submit;
  refresh: () => Promise<void>;
  content?: ReactNode;
  /** Native review pages keep directory scope fixed and do not hydrate switchers. */
  readOnlyShell?: boolean;
}) {
  const workflow = workflows[page.operationId];
  const [search, setSearch] = useState(""),
    [notice, setNotice] = useState("");
  const obj = record(page.data),
    items = Array.isArray(obj.items) ? obj.items.map(record) : undefined;
  const base = page.directory
    ? `${routes.admin}/identity-directories/${page.directory}`
    : undefined;
  const overview = page.operationId === "read";
  const heading =
    page.selectedProvider ||
    overview ||
    (!items &&
      ![
        "authentication_methods",
        "settings",
        "admin_profile",
        "administrator_view",
        "admin_session",
      ].includes(page.operationId))
      ? page.title
      : (workflow?.title ?? page.title);
  const EmptyIcon = navIcon(workflow?.title ?? "");
  const mainLinks = page.navigation.filter(
    (l) =>
      l.label !== "Account" &&
      (l.href === `${routes.admin}/identity-directories` ||
        l.href === `${routes.admin}/administrators` ||
        l.href === base ||
        (base &&
          [
            "users",
            "organizations",
            "groups",
            "resource-servers",
            "roles",
            "clients",
            "identity-providers",
            "authentication-methods",
            "connectors",
            "agents",
            "signing-keys",
            "audit-events",
            "access-history",
            "settings",
            "scope-catalog",
          ].some((p) => l.href === `${base}/${p}`))),
  );
  const localLinks = page.navigation.filter(
    (l) =>
      !mainLinks.includes(l) &&
      l.label !== "Account" &&
      !["authorization", "session"].includes(l.label),
  );
  const afterSave = async () => {
    await refresh();
    setNotice("Changes saved.");
  };
  const actionControl = (a: Action, target = heading) => (
    <ActionControl
      key={a.id + JSON.stringify(a.params)}
      action={a}
      target={target}
      op={operations[a.id]}
      submit={submit}
      afterSave={afterSave}
      path={page.path}
      nativeBase={routes.native}
    />
  );
  const sidebar = (
    <>
      <div className="console-context">
        <span className="eyebrow">Identity directory</span>
        {page.directory ? (
          readOnlyShell ? (
            <strong>{page.directoryName ?? "Current directory"}</strong>
          ) : (
            <DirectorySwitcher page={page} adminBase={routes.admin} />
          )
        ) : (
          <strong>Deployment workspace</strong>
        )}
        <a href={`${routes.admin}/identity-directories`}>
          {page.directory ? "View all directories" : "Manage your identity service"}
          <ArrowRight size={12} />
        </a>
      </div>
      <nav aria-label="Main navigation" className="console-nav">
        {[
          "Deployment",
          "Authentication",
          "Directory workspace",
          "Authorization",
          "Security",
          "Configuration",
        ].map((group) => {
          const links = mainLinks.filter((l) => groupFor(l.label) === group);
          return links.length ? (
            <div className="nav-group" key={group}>
              <p>{group}</p>
              {links.map((l) => {
                const Icon = navIcon(l.label),
                  active =
                    l.href === page.path ||
                    (l.href !== base &&
                      l.href !== `${routes.admin}/identity-directories` &&
                      page.path.startsWith(l.href + "/"));
                return (
                  <a key={l.href} href={l.href} aria-current={active ? "page" : undefined}>
                    <Icon size={17} />
                    {l.label}
                  </a>
                );
              })}
            </div>
          ) : null;
        })}
      </nav>
      <SidebarAccount
        name={page.accountName ?? "Administrator"}
        accountHref={`${routes.admin}/account`}
        signOutHref={`${routes.native}/admin_logout`}
      ></SidebarAccount>
    </>
  );
  const primary = page.actions.filter((a) => !destructive(a.id)),
    danger = page.actions.filter((a) => destructive(a.id));
  const fullAction = primary.find((a) => a.id === page.query.action && usesActionPage(a));
  return (
    <ConsoleShell
      headerActions={readOnlyShell ? undefined : <AppearanceControls page={page} />}
      productName="Customer Identity"
      brandHref={`${routes.admin}/identity-directories`}
      sidebar={sidebar}
      breadcrumb={<span>{page.directoryName ?? "Workspace"}</span>}
    >
      <div className="page-heading">
        <div>
          <p className="eyebrow">{page.directory ? "Directory workspace" : "Customer identity"}</p>
          <h1>{fullAction ? fullAction.label : heading}</h1>
          <p className="page-description">
            {fullAction
              ? actionDescription(fullAction)
              : page.selectedProvider
                ? "Manage this provider's credential configurations and application permissions."
                : (workflow?.description ?? "Manage your identity configuration.")}
          </p>
        </div>
        <div className="heading-actions">
          {page.directory && (
            <a
              className="console-button"
              href={`${routes.customer}/${page.directory}/login`}
              target="_blank"
              rel="noreferrer"
            >
              Open customer login
              <ArrowUpRight size={15} />
            </a>
          )}
          {!fullAction &&
            page.operationId !== "connector_list" &&
            items &&
            items.length > 0 &&
            primary.map((a) => actionControl(a))}
        </div>
      </div>
      {obj.retired === true && (
        <Panel
          title="Permanently deleted"
          description="New access is blocked. Audit history is retained; this configuration cannot be restored."
        >
          {page.operationId === "connector_read" && (
            <p>
              {text(obj.cleanup_pending)} provider cleanups pending; {text(obj.cleanup_unsupported)}{" "}
              unsupported; {text(obj.cleanup_unconfirmed)} unconfirmed. Pending cleanup is retried
              for up to 24 hours. For unsupported or unconfirmed cleanup, remove this app’s access
              in the provider account settings.
            </p>
          )}
        </Panel>
      )}
      {notice && (
        <p role="status" className="save-notice">
          <Check size={16} />
          {notice}
          <button
            type="button"
            className="icon-button"
            aria-label="Dismiss notification"
            onClick={() => setNotice("")}
          >
            <X size={16} />
          </button>
        </p>
      )}
      {localLinks.length > 0 && (
        <nav className="context-tabs" aria-label="Resource navigation">
          {localLinks.map((l) => (
            <a key={l.href} href={l.href}>
              {label(l.label)}
            </a>
          ))}
        </nav>
      )}
      {fullAction ? (
        <>
          <a className="back-link" href={page.path}>
            <ArrowLeft size={15} />
            Back to {workflow?.title.toLowerCase() ?? heading.toLowerCase()}
          </a>
          <Panel title={fullAction.label} description={actionDescription(fullAction)}>
            <EditForm
              action={fullAction}
              op={operations[fullAction.id]}
              onSubmit={submit}
              onDone={(result) => {
                window.location.href =
                  fullAction.id === "provider_create" && result.createdProviderId
                    ? `${page.path}/${encodeURIComponent(result.createdProviderId)}`
                    : page.path;
              }}
              reloadHref={page.path}
            />
            <a className="console-button mt-4" href={page.path}>
              Cancel
            </a>
          </Panel>
        </>
      ) : (
        <>
          {overview ? (
            <DirectoryOverview
              page={page}
              object={obj}
              base={base!}
              customerBase={routes.customer}
            />
          ) : null}
          {!content && page.operationId !== "connector_list" && page.filters.length > 0 && (
            <form className="api-filter" method="get" action={page.path}>
              {page.filters.map((k) => (
                <Field key={k}>
                  <FieldLabel htmlFor={`filter-${k}`}>{label(k)}</FieldLabel>
                  <Input id={`filter-${k}`} name={k} defaultValue={page.query[k] ?? ""} />
                </Field>
              ))}
              <Button>Apply filter</Button>
            </form>
          )}
          {!content && <ApplicationAuthentication page={page} nativeBase={routes.native} />}
          <IntegrationRelationships page={page} />
          {["settings", "provider_list", "provider_read"].includes(page.operationId) &&
            page.navigation.some((link) => link.label === "Authentication methods") && (
              <Panel
                title="Customer sign-in methods"
                description="Manage password and passkey availability on the dedicated Authentication methods page."
              >
                <a
                  className="console-button"
                  href={
                    page.navigation.find((link) => link.label === "Authentication methods")!.href
                  }
                >
                  Authentication methods
                </a>
              </Panel>
            )}
          {page.operationId === "authentication_methods" ? (
            <AuthenticationMethods page={page} nativeBase={routes.native} />
          ) : content ? (
            content
          ) : items && page.operationId === "connector_list" ? (
            <ProviderCatalog page={page} items={items} nativeBase={routes.native} />
          ) : items ? (
            <section className="console-table-panel" aria-label={heading}>
              <div className="table-toolbar">
                <div>
                  <strong>{items.length} on this page</strong>
                  <span>Results are loaded in pages of up to 25.</span>
                </div>
                {items.length > 0 && (
                  <Field className="table-search">
                    <FieldLabel className="sr-only" htmlFor="page-search">
                      Filter loaded results
                    </FieldLabel>
                    <div className="table-filter-control">
                      <Search size={16} aria-hidden="true" />
                      <Input
                        id="page-search"
                        placeholder="Filter loaded results…"
                        value={search}
                        onChange={(e) => setSearch(e.target.value)}
                      />
                    </div>
                  </Field>
                )}
              </div>
              {items.length === 0 ? (
                <Empty
                  title={`No ${workflow?.title.toLowerCase() ?? "items"} yet`}
                  description={emptyDescription(page.operationId, primary.length > 0)}
                  icon={<EmptyIcon size={25} />}
                  actions={primary.map((a) => actionControl(a))}
                />
              ) : (
                <Collection
                  items={items}
                  columns={workflow?.columns ?? []}
                  search={search}
                  clearSearch={() => setSearch("")}
                  actionControl={actionControl}
                />
              )}
              <div className="table-footer">
                <span>Filtering applies to the loaded results only.</span>
                {typeof obj.next_cursor === "string" && (
                  <a
                    className="console-button"
                    href={`${page.path}?${new URLSearchParams({ ...page.query, cursor: obj.next_cursor })}`}
                  >
                    Next page
                    <ArrowRight size={14} />
                  </a>
                )}
                {page.query.cursor && <a href={page.path}>First page</a>}
              </div>
            </section>
          ) : !overview ? (
            <>
              {page.operationId === "provider_read" && (
                <ProviderSetup
                  page={page}
                  object={obj}
                  actions={primary}
                  actionControl={actionControl}
                  customerBase={routes.customer}
                />
              )}
              {page.operationId === "agent_read" && obj.retired !== true && (
                <details className="mb-6 rounded-xl border p-5">
                  <summary className="cursor-pointer text-sm font-medium text-muted-foreground">
                    Integration setup guide
                  </summary>
                  <Panel
                    title="Setup reference"
                    description="Registration names the software actor; a customer must still approve every connected-service delegation."
                  >
                    <ol className="list-decimal pl-5 space-y-2">
                      <li>
                        The guided creation flow provisions a confidential OAuth client with PKCE
                        and your backend callbacks. Keep the one-time client secret in your agent
                        server.
                      </li>
                      <li>
                        Selected provider scopes become the application's allowance. Assign
                        customers or groups to the application; each customer separately approves
                        provider access.
                      </li>
                      <li>
                        Enable the directory's connected-app policy and configure each connected
                        service and its exact callback.
                      </li>
                      <li>
                        Start Connect from the agent application. The customer connects their own
                        service account, then separately approves the provider scopes, account and
                        expiry. Test the application tools and credential revocation from that same
                        session.
                      </li>
                    </ol>
                    <p className="mt-3">
                      Add multiple services to this agent. Each service requires separate customer
                      consent; adding a service does not expand an existing approval.
                    </p>
                  </Panel>
                </details>
              )}
              {page.operationId === "connector_read" && obj.retired !== true && (
                <Panel
                  title="Set up this connected service"
                  description="This connector configures provider OAuth authorization and the exact upstream scope catalog."
                >
                  {typeof obj.connected_app_id === "string" && (
                    <a
                      className="inline-flex mb-4 text-sm text-primary hover:underline"
                      href={`${base}/connectors/apps/${obj.connected_app_id}`}
                    >
                      ← View Connected app configurations
                    </a>
                  )}
                  <p className="mb-4">
                    Provider scopes:{" "}
                    {Array.isArray(obj.scopes)
                      ? obj.scopes.map(String).join(", ")
                      : "Not configured"}
                    . Applications implement provider tools. Customer consent and backend
                    authentication are required for token delivery.
                  </p>
                  <ol className="grid gap-4 list-decimal pl-5">
                    <li>
                      Register a confidential OAuth application with this service. Keep connection
                      credentials separate from sign-in provider credentials.
                    </li>
                    <li>Register the callback URL below exactly, including its port and path.</li>
                    <li>
                      Configure its consent screen, PKCE S256, refresh access and the scopes
                      declared for this connector.
                    </li>
                    <li>
                      Use Configure connector to enter the client ID and client secret, then enable
                      it. Stored secrets cannot be viewed.
                    </li>
                    <li>
                      Create an agent and select this service, then test from its conversation.
                      Saving these settings does not prove a successful provider connection.
                    </li>
                  </ol>
                  {typeof obj.callback_url === "string" && <CopyValue value={obj.callback_url} />}
                  <p>
                    Customers approve provider permissions and agent permissions separately.
                    Connecting never grants an agent access automatically.
                  </p>
                </Panel>
              )}
              {page.operationId === "admin_resource_read" &&
                typeof obj.connector_id === "string" && (
                  <Panel
                    title="Connected app"
                    description="This legacy resource was generated for a retired connected-service action. Provider authorization now uses the provider scope catalog."
                  >
                    <a
                      className="console-button"
                      href={`${page.path.split("/resource-servers")[0]}/connectors/${obj.connector_id}`}
                    >
                      View connected app
                    </a>
                  </Panel>
                )}
              <Detail object={obj} kind={page.operationId} />
              {page.protocol && <ProtocolPanel page={page} />}
            </>
          ) : null}
          {!items &&
            page.operationId !== "authentication_methods" &&
            primary.some(
              (a) =>
                page.operationId !== "provider_read" ||
                !["provider_secret", "provider_update"].includes(a.id),
            ) && (
              <Panel
                title="Manage configuration"
                description="Changes apply to this resource only."
              >
                <div className="action-list">
                  {primary
                    .filter(
                      (a) =>
                        page.operationId !== "provider_read" ||
                        !["provider_secret", "provider_update"].includes(a.id),
                    )
                    .map((a) => actionControl(a))}
                </div>
              </Panel>
            )}
          {danger.length > 0 && (
            <Panel
              title="Lifecycle & access"
              description="These actions can affect access. Review the confirmation before continuing."
            >
              <div className="action-list">{danger.map((a) => actionControl(a))}</div>
            </Panel>
          )}
        </>
      )}
    </ConsoleShell>
  );
}
const policyLabel = (value: Json | undefined) =>
  value === "open"
    ? "Open signup"
    : value === "invite_only"
      ? "Invitation only"
      : value === "closed"
        ? "Closed"
        : "Unavailable";

function emptyDescription(operation: string, canCreate: boolean): string {
  if (!canCreate)
    return operation === "audit_events"
      ? "Recorded activity will appear here as customers sign in and administrators make changes."
      : "There are no records on this page. Records appear here when they are available to your account.";
  return (
    (
      {
        list: "Create your first directory to keep its customers, applications and sign-in policies together.",
        admin_customer_list:
          "Invite your first customer or create a test account to try your sign-in experience.",
        organization_admin_list:
          "Create an organization to bring a customer team and its memberships together.",
        admin_client_list:
          "Register your application to configure sign-in, redirect URLs and access.",
        provider_list: "Connect an identity provider to offer customers another way to sign in.",
        admin_group_list: "Create a group to organize customers and manage their access together.",
        admin_role_list: "Create a role to define a reusable set of application permissions.",
        admin_resource_list:
          "Add a protected API, then define the scopes your applications can request.",
        signing_list: "Stage a signing key, then review and activate it before issuing tokens.",
        administrator_list: "Invite an administrator to help manage this identity service.",
      } as Record<string, string>
    )[operation] ?? "Use the action below to add the first entry to this collection."
  );
}

/** Manual checks explain expected results without manufacturing test status or authority. */
function AuthenticationGuide({
  page,
  object,
  customerBase,
}: {
  page: Page;
  object: Record<string, Json>;
  customerBase: string;
}) {
  const login = `${customerBase}/${page.directory}/login`;
  const link = (name: string) => {
    const destination = page.navigation.find((item) => item.label === name);
    return destination ? (
      <a className="text-link" href={destination.href}>
        Manage {name.toLowerCase()}
        <ArrowRight size={14} />
      </a>
    ) : null;
  };
  const onboarding =
    object.signup_policy === "open"
      ? "Open signup is enabled. Register a dedicated test customer from the customer login screen, or invite one from Customers. Complete any required email verification or activation."
      : object.signup_policy === "invite_only"
        ? "Registration is invitation only. Invite a dedicated test customer from Customers and complete the invitation and activation flow."
        : object.signup_policy === "closed"
          ? "Public registration is closed. Provision a dedicated test customer from Customers and complete its account setup before trying sign-in."
          : "Check Directory settings for the current signup policy before creating or inviting a dedicated test customer.";
  return (
    <Panel
      title="Test your authentication experience"
      description="Walk through customer sign-in and organization access before connecting real users."
    >
      <p className="panel-note">
        <CircleHelp size={16} />
        These are manual checks, not automated test results. Your administrator account is separate
        from a customer account.
      </p>
      <details className="auth-testing-guide">
        <summary>
          Customer and organization test guide <ChevronDown size={16} />
        </summary>
        <ol className="auth-test-steps">
          <li>
            <h3>Prepare a test customer</h3>
            <p>{onboarding}</p>
            <p>
              <strong>Expected:</strong> the customer account is active in this directory and can
              use its own credentials.
            </p>
            {link("Customers")}
            {link("Directory settings")}
          </li>
          <li>
            <h3>Try customer sign-in</h3>
            <p>
              Copy the customer login link and open it in a private browser window. Sign in with the
              test customer, then sign out and try an incorrect password. Your administrator
              credentials do not grant customer access.
            </p>
            <div className="test-login-link">
              <a href={login} target="_blank" rel="noreferrer">
                Open test customer login
                <ArrowUpRight size={14} />
              </a>
              <CopyLoginLink path={login} />
            </div>
            <p>
              <strong>Expected:</strong> valid credentials open the customer account; incorrect
              credentials are rejected. Customer login alone does not test your application's OAuth
              callback.
            </p>
          </li>
          <li>
            <h3>Test an organization journey</h3>
            <p>
              {object.allow_organization_creation === true
                ? "The customer may create an organization in the customer portal. You can also provision one from Organizations."
                : object.allow_organization_creation === false
                  ? "Customer organization creation is disabled. Provision an organization from Organizations and configure its memberships."
                  : "Check Directory settings to see whether customers may create organizations; otherwise provision one from Organizations."}{" "}
              Add or invite a second test customer and complete any invitation. Use a separate
              browser session for each customer.
            </p>
            <p>
              <strong>Expected:</strong> members can access their organization, a non-member cannot,
              and an ordinary member cannot perform owner-only actions. Membership is authorization
              after sign-in; an organization does not have a shared login password.
            </p>
            {link("Organizations")}
          </li>
          <li>
            <h3>Verify sign-in from your application</h3>
            <p>
              Register your application's exact callback URL, enable its supported interactive flow,
              and review Protocol readiness. Start sign-in from the application using an OIDC client
              with PKCE (S256), state and nonce. After the callback, verify the expected identity
              and permissions in the application.
            </p>
            <p>
              <strong>Expected:</strong> the intended customer can use the application under its
              configured access policy. Where assignments or roles restrict access, repeat with an
              unassigned customer and confirm denial. Organization membership alone does not
              automatically grant application access. For organization-specific sign-in, start your
              application’s organization-bound flow and confirm that a member succeeds while a
              non-member is denied.
            </p>
            {link("Applications")}
            {link("Roles")}
          </li>
          <li>
            <h3>Review and clean up</h3>
            <p>
              Review the recorded sign-in and administration events in Audit log. Sign out of test
              sessions and suspend test customers when finished. Use a separate test directory for
              changes that could interrupt real users.
            </p>
            {link("Audit log")}
          </li>
        </ol>
      </details>
    </Panel>
  );
}
/** Resolve the origin only on interaction so alternate hosts and SSR remain safe. */
function CopyLoginLink({ path }: { path: string }) {
  const [message, setMessage] = useState("Copy login link");
  return (
    <button
      type="button"
      className="console-button"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(new URL(path, window.location.origin).href);
          setMessage("Login link copied");
        } catch {
          setMessage("Copy the link address from the link beside this button");
        }
      }}
    >
      <Copy size={14} />
      <span aria-live="polite">{message}</span>
    </button>
  );
}

function DirectoryOverview({
  page,
  object,
  base,
  customerBase,
}: {
  page: Page;
  object: Record<string, Json>;
  base: string;
  customerBase: string;
}) {
  const activity = page.overview?.find((p) => p.label === "Recent activity");
  return (
    <>
      <div className="overview-summary">
        <div>
          <span>Directory status</span>
          <StatusBadge value={text(object.status)} />
        </div>
        <div>
          <span>Customer registration</span>
          <strong>{policyLabel(object.signup_policy)}</strong>
        </div>
        <div>
          <span>Organizations</span>
          <strong>
            {object.allow_organization_creation
              ? "Customer creation enabled"
              : "Managed by administrators"}
          </strong>
        </div>
      </div>
      <AuthenticationGuide page={page} object={object} customerBase={customerBase} />
      <ProtocolPanel page={page} />
      <Panel
        title="Set up your customer experience"
        description="Configure each building block before connecting your application."
      >
        <div className="setup-grid">
          {page.overview
            ?.filter((p) => p.label !== "Recent activity")
            .map((p, i) => {
              const items = record(p.data).items,
                count = Array.isArray(items) ? items.length : undefined;
              return (
                <div className="setup-card" key={p.label}>
                  <span className="step-number">0{i + 1}</span>
                  <h3>{p.label}</h3>
                  <p>
                    {p.label === "Applications"
                      ? "Register an application and configure its redirect URLs and access."
                      : p.label === "Identity providers"
                        ? "Connect external sign-in methods for your customers."
                        : "Configure signing custody and manage keys for issued tokens."}
                  </p>
                  <span className="setup-state">
                    {p.state === "forbidden"
                      ? "Requires additional permission"
                      : p.state === "unavailable"
                        ? "Status temporarily unavailable"
                        : count
                          ? "Configuration available"
                          : "No configuration yet"}
                  </span>
                  {p.state !== "forbidden" && (
                    <a href={p.href}>
                      Manage {p.label.toLowerCase()}
                      <ArrowRight size={14} />
                    </a>
                  )}
                </div>
              );
            })}
        </div>
        <p className="panel-note">
          <CircleHelp size={14} />
          Configuration presence does not guarantee token issuance readiness. Review application
          settings and signing keys before integration.
        </p>
      </Panel>
      {activity && (
        <Panel
          title="Recent activity"
          description="The latest available events for this directory."
          action={
            activity.state !== "forbidden" ? (
              <a href={activity.href}>
                View audit log
                <ArrowUpRight size={13} />
              </a>
            ) : undefined
          }
        >
          {activity.state !== "available" ? (
            <p className="panel-note">
              {activity.state === "forbidden"
                ? "Audit permission is required to view activity."
                : "Activity is temporarily unavailable."}
            </p>
          ) : (
            <div className="activity-list">
              {Array.isArray(record(activity.data).items) &&
                (record(activity.data).items as Json[]).map((item, i) => {
                  const r = record(item);
                  return (
                    <div key={i}>
                      <span className="activity-dot" />
                      <div>
                        <strong>{text(r.action ?? r.event_type ?? r.kind)}</strong>
                        <small>
                          {text(
                            r.created_at ??
                              r.occurred_at ??
                              (typeof r.occurred_at_seconds === "number"
                                ? new Date(r.occurred_at_seconds * 1000).toISOString()
                                : undefined),
                          )}
                        </small>
                      </div>
                    </div>
                  );
                })}
              {Array.isArray(record(activity.data).items) &&
                (record(activity.data).items as Json[]).length === 0 && (
                  <p>No recorded activity yet.</p>
                )}
            </div>
          )}
        </Panel>
      )}
      <Panel title="Directory details">
        <dl className="detail-fields">
          <div>
            <dt>Directory ID</dt>
            <dd>
              {page.directory}
              <CopyValue value={page.directory!} />
            </dd>
          </div>
          <div>
            <dt>Issuer</dt>
            <dd>
              {text(object.issuer)}
              {typeof object.issuer === "string" && <CopyValue value={object.issuer} />}
            </dd>
          </div>
        </dl>
        <a className="text-link" href={`${base}/settings`}>
          Manage registration policies
          <ArrowRight size={14} />
        </a>
      </Panel>
    </>
  );
}

function ProtocolPanel({ page }: { page: Page }) {
  const p = page.protocol;
  if (!p) return null;
  return (
    <Panel
      title="Protocol readiness"
      description="Current capabilities reported by the identity API."
    >
      <p className="panel-note">
        Google and other external providers sign customers in to this directory. These checks
        concern this directory issuing tokens to your applications.
      </p>
      <div className="readiness-checks">
        {p.checks?.map((check) => (
          <section key={check.title}>
            <h3>{check.title}</h3>
            <p>{check.message}</p>
            {check.title === "Signing keys" ? (
              <p>
                Stage an ES256 signing key, then activate it. If an active key exists but discovery
                remains unavailable, ask the deployment operator to check signing-backend
                configuration and access.
              </p>
            ) : (
              <p>
                For customer sign-in, enable authorization code with PKCE, register the exact
                callback URL and include the openid scope. Public clients use no shared secret;
                confidential clients need a configured client secret. Enable the application when
                its setup is complete. Machine clients need client credentials, a secret and an
                enabled resource scope.
              </p>
            )}
            {check.href && (
              <a className="text-link" href={check.href}>
                Review {check.title.toLowerCase()}
                <ArrowRight size={14} />
              </a>
            )}
          </section>
        ))}
      </div>
      {p.state === "unavailable" ? (
        <p className="panel-note">
          Readiness is unavailable. Verify signing configuration and service availability.
        </p>
      ) : (
        <>
          <p className="readiness-state">
            {p.tokenEndpoint
              ? "Ready to issue tokens for the supported flows below."
              : "Not ready to issue tokens. Review the setup checks above. Interactive flows also require the deployment’s hosted UI origin."}
          </p>
          <div className="value-list">
            {p.grants.map((g) => (
              <span key={g}>{g}</span>
            ))}
          </div>
          {p.issuer && (
            <dl className="detail-fields">
              <div>
                <dt>Discovery URL</dt>
                <dd>
                  {p.issuer}/.well-known/openid-configuration
                  <CopyValue value={`${p.issuer}/.well-known/openid-configuration`} />
                </dd>
              </div>
              {p.authorizationEndpoint && (
                <div>
                  <dt>Authorization endpoint</dt>
                  <dd>
                    {p.authorizationEndpoint}
                    <CopyValue value={p.authorizationEndpoint} />
                  </dd>
                </div>
              )}
              {p.tokenEndpoint && (
                <div>
                  <dt>Token endpoint</dt>
                  <dd>
                    {p.tokenEndpoint}
                    <CopyValue value={p.tokenEndpoint} />
                  </dd>
                </div>
              )}
            </dl>
          )}
        </>
      )}
    </Panel>
  );
}

export { CustomerWorkspace } from "./customer-workspace";
