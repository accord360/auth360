import { SidebarAccount } from "@auth360/identity-core-ui/components/sidebar-account";
import { useState } from "react";
import {
  Plug,
  ArrowLeft,
  UserRound,
  Building2,
  Fingerprint,
  ShieldCheck,
  Monitor,
  Search,
  Check,
  X,
} from "lucide-react";
import { ConsoleShell, Panel, Button, Input, Field, FieldLabel } from "@auth360/identity-core-ui";
import { AppearanceControls } from "./workspace-controls";
import { ActionControl, usesActionPage, Collection, Empty, Value, record } from "./presentation";
import { workflows, destructive } from "./workflows";
import type { Page, Action, Json } from "./models";
import { EditForm, actionDescription, type Operation, type Submit } from "./form";

/** Customer-only presentation. The host supplies authorized data and mutations. */
export function CustomerWorkspace({
  page,
  operations,
  submit,
  refresh,
  routes = { customer: "/identity-directories", native: "/native" },
}: {
  page: Page;
  routes?: { customer: string; native: string };
  operations: Record<string, Operation>;
  submit: Submit;
  refresh: () => Promise<void>;
}) {
  const [search, setSearch] = useState("");
  const [notice, setNotice] = useState("");
  const base = `${routes.customer}/${page.directory}`;
  const profile = page.operationId === "customer_profile";
  const security = page.operationId === "customer_security";
  const linked = page.operationId === "external_links";
  const object = { ...record(page.data) };
  if (page.operationId === "agent_access_read" && typeof object.expires_at === "number")
    object.expires_at = new Date(object.expires_at * 1000).toISOString();
  const items = Array.isArray(object.items)
    ? object.items.map((raw) => {
        const row = { ...record(raw) };
        if (page.operationId === "customer_sessions") {
          row.status = row.revoked ? "revoked" : "Not revoked";
          for (const field of ["issued_at", "expires_at"])
            if (typeof row[field] === "number")
              row[field] = new Date(Number(row[field]) * 1000).toISOString();
          if (row.revoked) row.__actions = [];
        }
        if (page.operationId === "organization_customer_members") {
          row.status = row.active ? "active" : "Inactive";
          if (!row.active) row.__actions = [];
        }
        if (page.operationId === "organization_customer_invitations") {
          row.status = row.consumed ? "Accepted" : "Not accepted";
          if (row.consumed) row.__actions = [];
        }
        if (page.operationId === "agent_access_list" && typeof row.expires_at === "number")
          row.expires_at = new Date(row.expires_at * 1000).toISOString();
        if (linked) {
          row.provider_name =
            page.providers.find((provider) => provider.id === row.provider_id)?.name ?? row.issuer;
          row.status = row.active ? "active" : "Disconnected";
          if (!row.active) row.__actions = [];
        }
        return row;
      })
    : undefined;
  const workflow = workflows[page.operationId];
  const heading = profile
    ? page.title
    : page.operationId === "organization_customer_read"
      ? page.title
      : (workflow?.title ?? page.title);
  const afterSave = async () => {
    await refresh();
    setNotice("Changes saved.");
  };
  const control = (action: Action, target = heading) => (
    <ActionControl
      key={action.id + JSON.stringify(action.params)}
      action={action}
      target={target}
      op={
        action.id === "organization_customer_create"
          ? {
              ...operations[action.id],
              fields: operations[action.id].fields.filter((field) => field.name !== "owner_id"),
            }
          : operations[action.id]
      }
      submit={submit}
      afterSave={afterSave}
      path={page.path}
      nativeBase={routes.native}
    />
  );
  const links = [
    ["My profile", "/account", UserRound],
    ["Organizations", "/organizations", Building2],
    ["Linked identities", "/account/linked-identities", Fingerprint],
    ["Connections", "/account/connections", Fingerprint],
    ["Agent access", "/account/agent-grants", ShieldCheck],
    ["Security", "/account/security", ShieldCheck],
    ["Sessions", "/account/sessions", Monitor],
  ] as const;
  const sidebar = (
    <>
      <div className="console-context">
        <span className="eyebrow">Your account</span>
        <strong>{page.directoryName ?? "Customer workspace"}</strong>
        <p className="text-sm text-muted-foreground">
          Personal details, team access and sign-in security.
        </p>
      </div>
      <nav aria-label="Main navigation" className="console-nav">
        <div className="nav-group">
          <p>My workspace</p>
          {links.map(([name, path, Icon]) => (
            <a
              key={path}
              href={base + path}
              aria-current={
                page.path === base + path ||
                (path === "/organizations" && page.path.startsWith(base + path + "/"))
                  ? "page"
                  : undefined
              }
            >
              <Icon size={17} />
              {name}
            </a>
          ))}
        </div>
      </nav>
      <SidebarAccount
        name={page.accountName ?? "My account"}
        accountHref={base + "/account"}
        signOutHref={`${routes.native}/customer_logout?identity_directory_id=${page.directory}`}
      ></SidebarAccount>
    </>
  );
  const localLinks = page.navigation.filter(
    (link) => page.path.includes("/organizations/") && link.href.includes("/organizations/"),
  );
  const organizationPath = page.path.match(/^(.*\/organizations\/[^/]+)/)?.[1];
  const regular = page.actions.filter((action) => !destructive(action.id));
  const fullAction = regular.find(
    (action) => action.id === page.query.action && usesActionPage(action),
  );
  const danger = page.actions.filter(
    (action) =>
      destructive(action.id) &&
      !(action.id === "agent_access_revoke" && object.status === "revoked"),
  );
  const primary = Object.fromEntries(
    Object.entries(object).filter(
      ([key]) =>
        !key.startsWith("__") &&
        !["id", "identity_directory_id", "revision", "security_revision", "next_cursor"].includes(
          key,
        ),
    ),
  );
  const metadata = Object.fromEntries(
    Object.entries(object).filter(([key]) =>
      ["id", "revision", "identity_directory_id", "security_revision"].includes(key),
    ),
  );
  return (
    <ConsoleShell
      headerActions={<AppearanceControls page={page} />}
      productName="Customer Identity"
      sidebar={sidebar}
      brandHref={base + "/account"}
      audience="My account"
      breadcrumb={<span>{page.directoryName ?? "Personal workspace"}</span>}
    >
      <div className="page-heading">
        <div>
          <p className="eyebrow">{profile ? "My profile" : "Personal workspace"}</p>
          <h1>{fullAction?.label ?? heading}</h1>
          <p className="page-description">
            {fullAction ? actionDescription(fullAction) : workflow?.description}
          </p>
        </div>
        <div className="heading-actions">
          {!fullAction && !security && regular.map((a) => control(a))}
        </div>
      </div>
      {fullAction ? (
        <>
          <a className="back-link" href={page.path}>
            <ArrowLeft size={15} />
            Back to {heading.toLowerCase()}
          </a>
          <Panel title={fullAction.label} description={actionDescription(fullAction)}>
            <EditForm
              action={fullAction}
              op={
                fullAction.id === "organization_customer_create"
                  ? {
                      ...operations[fullAction.id],
                      fields: operations[fullAction.id].fields.filter(
                        (field) => field.name !== "owner_id",
                      ),
                    }
                  : operations[fullAction.id]
              }
              onSubmit={submit}
              onDone={() => {
                window.location.href = page.path;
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
          {page.connectionError && (
            <p role="alert" className="form-error">
              {page.connectionError}
            </p>
          )}
          {page.operationId.startsWith("agent_access_") && (
            <Panel title="You control agent access">
              <p>
                Start from your application's Connect button to approve provider permissions for
                your connected account. The application implements its own tools and may share
                permitted data with its model.
              </p>
              <p className="mt-3 text-sm text-muted-foreground">
                Revoking blocks future credential delivery. Already delivered provider tokens may
                remain usable until provider expiry or revocation. Your personal connection remains
                available until you disconnect it. Reconnect requires fresh agent approval.
              </p>
            </Panel>
          )}
          {page.operationId === "connection_list" && (
            <section className="connection-services" aria-label="Available services">
              <h2>Connect a service</h2>
              <p className="text-muted-foreground">
                Choose an account to connect. You decide which agents can use it in a separate
                approval.
              </p>
              <div className="connection-service-grid">
                {page.connectionOptions?.map((connector) => (
                  <article className="connection-service-card" key={connector.id}>
                    <span className="connection-service-icon">
                      <Plug size={22} aria-hidden="true" />
                    </span>
                    <div>
                      <h3>{connector.name}</h3>
                      <p>Securely connect your account to make approved actions available.</p>
                    </div>
                    <form method="post" action={`${base}/connections/${connector.id}/start`}>
                      <input type="hidden" name="_csrf" value={page.csrf} />
                      <Button aria-label={`Connect ${connector.name}`}>Connect</Button>
                    </form>
                  </article>
                ))}
              </div>
              {!page.connectionOptions?.length && (
                <p>
                  No services are available yet. Ask your administrator to enable a connected app.
                </p>
              )}
              <p className="connection-service-note">
                You may be asked to sign in again and approve access with the service provider.
              </p>
              {items?.length === 0 && (
                <p className="connection-service-note">
                  You haven’t connected any accounts yet. Connected accounts will appear here.
                </p>
              )}
            </section>
          )}
          {page.operationId === "connection_read" && (
            <Panel
              title="Connection access"
              description="Reconnect to restore permission or renew credentials for the same service account. Existing agent approvals become invalid and need fresh consent."
            >
              {typeof object.connector_id === "string" &&
                typeof object.id === "string" &&
                page.connectionOptions?.some((c) => c.id === object.connector_id) && (
                  <form method="post" action={`${base}/connections/${object.connector_id}/start`}>
                    <input type="hidden" name="_csrf" value={page.csrf} />
                    <input type="hidden" name="reconnect_id" value={object.id} />
                    <Button>Reconnect account</Button>
                  </form>
                )}
              <p className="mt-3 break-words text-sm">
                Provider-granted scopes:{" "}
                {Array.isArray(object.scopes)
                  ? object.scopes.map(String).join(", ")
                  : "Unavailable"}
                . Application approval is separate.
              </p>
              <p className="mt-3 text-sm text-muted-foreground">
                Disconnect stops future credential delivery. Already delivered provider tokens and
                accepted requests follow the provider's expiry and revocation behavior. Upstream
                revocation is tracked separately; you can also remove access in your provider’s
                account permissions.
              </p>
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
          {organizationPath && (
            <nav className="context-tabs" aria-label="Organization navigation">
              <a href={base + "/organizations"}>All organizations</a>
              <a href={organizationPath}>Overview</a>
              {localLinks
                .filter((l) => l.href !== organizationPath)
                .map((l) => (
                  <a key={l.href} href={l.href}>
                    {l.label === "me"
                      ? "Your role"
                      : l.label.charAt(0).toUpperCase() + l.label.slice(1)}
                  </a>
                ))}
            </nav>
          )}
          {page.operationId === "organization_customer_list" &&
            !page.actions.some((action) => action.id === "organization_customer_create") && (
              <Panel title="Join an organization">
                <p>
                  This directory does not allow customers to create organizations. Ask an
                  organization owner to invite you using your account’s email address.
                </p>
              </Panel>
            )}
          {items && page.operationId === "connection_list" && !items.length ? null : items ? (
            <section className="console-table-panel customer-table-panel">
              <div className="table-toolbar">
                <div>
                  <strong>{items.length} on this page</strong>
                  <p>Filtering applies to the loaded results only.</p>
                </div>
                {items.length > 0 && (
                  <Field className="table-search">
                    <FieldLabel className="sr-only" htmlFor="customer-page-search">
                      Filter loaded results
                    </FieldLabel>
                    <div className="table-filter-control">
                      <Search size={16} aria-hidden="true" />
                      <Input
                        id="customer-page-search"
                        placeholder="Filter loaded results…"
                        value={search}
                        onChange={(event) => setSearch(event.target.value)}
                      />
                    </div>
                  </Field>
                )}
              </div>
              {items.length ? (
                <Collection
                  items={items}
                  columns={workflow?.columns ?? []}
                  search={search}
                  clearSearch={() => setSearch("")}
                  actionControl={control}
                />
              ) : (
                <Empty
                  title={
                    linked
                      ? "No linked identities"
                      : `No ${workflow?.title.toLowerCase() ?? "records"} yet`
                  }
                  description={
                    linked
                      ? "Link a sign-in provider below to use it with this account. Your existing account and memberships stay together."
                      : page.operationId === "organization_customer_list"
                        ? page.actions.some(
                            (action) => action.id === "organization_customer_create",
                          )
                          ? "Create an organization for your team, or ask an organization owner for an invitation."
                          : "Organizations you join by invitation will appear here."
                        : "New entries will appear here when they are available to your account."
                  }
                  icon={linked ? <Fingerprint size={25} /> : <Building2 size={25} />}
                />
              )}
              {typeof object.next_cursor === "string" && (
                <a
                  className="console-button"
                  href={`${page.path}?${new URLSearchParams({ ...page.query, cursor: object.next_cursor })}`}
                >
                  Next page
                </a>
              )}
            </section>
          ) : security ? (
            <>
              {object.recent_authentication_required === true && (
                <Panel
                  title="Sign in again to make security changes"
                  description="Some changes require a recent sign-in. Reauthenticate before changing passwords or linked identities."
                >
                  <a className="console-button" href={base + "/login"}>
                    Sign in again
                  </a>
                </Panel>
              )}
              <Panel
                title="Password"
                description={
                  object.has_password === true
                    ? "A password is configured for this account. Use the secure form to change it."
                    : "You do not have a password configured. You can add one as another way to sign in."
                }
              >
                <div className="heading-actions">{regular.map((a) => control(a))}</div>
              </Panel>
              <Panel
                title="Sign-in methods"
                description="Review external providers connected to your account. Linking always requires signing in with the provider."
              >
                <a className="console-button" href={base + "/account/linked-identities"}>
                  Manage linked identities
                </a>
              </Panel>
              <Panel
                title="Active sessions"
                description="Review your sessions and revoke access you no longer recognize."
              >
                <a className="console-button" href={base + "/account/sessions"}>
                  Review sessions
                </a>
              </Panel>
            </>
          ) : (
            <Panel
              title={
                profile
                  ? "Personal information"
                  : page.operationId === "customer_session"
                    ? "Current session"
                    : "Overview"
              }
            >
              <Value
                value={Object.fromEntries(
                  Object.entries(primary).map(([key, value]) => [
                    key === "identifier" ? "email_address" : key,
                    key.endsWith("_seconds") && typeof value === "number"
                      ? new Date(value * 1000).toISOString()
                      : value,
                  ]),
                )}
              />
            </Panel>
          )}
          {linked && (
            <Panel
              title="Connect a sign-in provider"
              description="Choose a provider and sign in to confirm it belongs to you. Accounts are never linked just because their email addresses match."
            >
              {page.providers.length ? (
                <div className="heading-actions">
                  {page.providers.map((provider) => (
                    <form
                      key={provider.id}
                      method="post"
                      action={`${base}/external/${provider.id}/link`}
                    >
                      <input type="hidden" name="_csrf" value={page.browserCsrf} />
                      <Button>Link {provider.name}</Button>
                    </form>
                  ))}
                </div>
              ) : (
                <p className="text-muted-foreground">
                  No providers are available for linking. Contact your administrator to configure a
                  sign-in provider.
                </p>
              )}
            </Panel>
          )}
          {page.operationId === "customer_sessions" && (
            <a className="console-button" href={base + "/account/session"}>
              View current session
            </a>
          )}
          {!items && Object.keys(metadata).length > 0 && (
            <details className="console-panel">
              <summary className="cursor-pointer font-medium">Account and support details</summary>
              <div className="mt-4">
                <Value value={metadata as Json} />
              </div>
            </details>
          )}
          {danger.length > 0 && (
            <Panel
              title="Manage access"
              description="These actions can interrupt access. Review the confirmation before continuing."
            >
              <div className="heading-actions">{danger.map((a) => control(a))}</div>
            </Panel>
          )}
        </>
      )}
    </ConsoleShell>
  );
}
