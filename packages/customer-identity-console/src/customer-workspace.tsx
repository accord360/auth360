import { instantDate } from "@auth360/ui-localization/instant";
import { msg } from "@auth360/ui-localization";
import { LocaleControls } from "@auth360/ui-localization/controls";
import { SidebarAccount } from "@auth360/identity-core-ui/components/sidebar-account";
import { useState, type ReactNode } from "react";
import {
  ArrowLeft,
  UserRound,
  Building2,
  Fingerprint,
  ShieldCheck,
  Monitor,
  Search,
  Check,
  X,
  AlertCircle,
} from "lucide-react";
import { ConsoleShell, Panel, Button, Input, Field, FieldLabel } from "@auth360/identity-core-ui";
import { CustomerConnections } from "./customer-connections";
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
  content,
  routes = { customer: "/identity-directories", native: "/native" },
}: {
  page: Page;
  routes?: { customer: string; native: string };
  operations: Record<string, Operation>;
  submit: Submit;
  refresh: () => Promise<void>;
  content?: ReactNode;
}) {
  const [search, setSearch] = useState("");
  const [notice, setNotice] = useState("");
  const base = `${routes.customer}/${page.directory}`;
  const profile = page.operationId === "customer_profile";
  const security = page.operationId === "customer_security";
  const linked = page.operationId === "external_links";
  const object = { ...record(page.data) };
  if (page.operationId === "agent_access_read" && typeof object.expires_at === "number")
    object.expires_at = instantDate(object.expires_at)?.toISOString() ?? "";
  const items = Array.isArray(object.items)
    ? object.items.map((raw) => {
        const row = { ...record(raw) };
        if (page.operationId === "customer_sessions") {
          row.status = row.revoked ? "revoked" : msg("notRevoked");
          for (const field of ["issued_at", "expires_at"])
            if (typeof row[field] === "number")
              row[field] = instantDate(Number(row[field]))?.toISOString() ?? "";
          if (row.revoked) row.__actions = [];
        }
        if (page.operationId === "organization_customer_members") {
          row.status = row.active ? "active" : msg("inactive");
          if (!row.active) row.__actions = [];
        }
        if (page.operationId === "organization_customer_invitations") {
          row.status = row.consumed ? msg("accepted") : msg("notAccepted");
          if (row.consumed) row.__actions = [];
        }
        if (page.operationId === "agent_access_list" && typeof row.expires_at === "number")
          row.expires_at = instantDate(row.expires_at)?.toISOString() ?? "";
        if (linked) {
          row.provider_name =
            page.providers.find((provider) => provider.id === row.provider_id)?.name ?? row.issuer;
          row.status = row.active ? "active" : msg("disconnected");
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
    setNotice(msg("changesSaved"));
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
    [msg("myProfile"), "/account", UserRound],
    [msg("organizations"), "/organizations", Building2],
    [msg("linkedIdentities"), "/account/linked-identities", Fingerprint],
    [msg("connections"), "/account/connections", Fingerprint],
    [msg("agentAccess"), "/account/agent-grants", ShieldCheck],
    [msg("accessHistory"), "/account/access-history", ShieldCheck],
    [msg("security"), "/account/security", ShieldCheck],
    [msg("sessions"), "/account/sessions", Monitor],
  ] as const;
  const sidebar = (
    <>
      <div className="console-context">
        <span className="eyebrow">{msg("yourAccount")}</span>
        <strong>{page.directoryName ?? msg("customerWorkspace")}</strong>
        <p className="text-sm text-muted-foreground">
          {msg("personalDetailsTeamAccessAndSignInSecurity")}
        </p>
      </div>
      <nav aria-label={msg("mainNavigation")} className="console-nav">
        <div className="nav-group">
          <p>{msg("myWorkspace")}</p>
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
        name={page.accountName ?? msg("myAccount")}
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
      headerActions={
        <AppearanceControls
          page={page}
          language={
            <LocaleControls
              action={`${routes.native.replace(/\/native$/, "")}/locale`}
              returnTo={page.path}
            />
          }
        />
      }
      productName={msg("customerIdentity")}
      sidebar={sidebar}
      brandIcon={routes.native.replace(/\/native$/, "") + "/favicon.svg"}
      brandHref={base + "/account"}
      audience={msg("myAccount")}
      breadcrumb={<span>{page.directoryName ?? msg("personalWorkspace")}</span>}
    >
      <div className="page-heading">
        <div>
          <p className="eyebrow">{profile ? msg("myProfile") : msg("personalWorkspace")}</p>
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
            {msg("inlineBackTo")}
            {heading.toLowerCase()}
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
              {msg("cancel")}
            </a>
          </Panel>
        </>
      ) : (
        <>
          {page.connectionError && (
            <div role="alert" className="connection-error">
              <AlertCircle size={17} aria-hidden="true" />
              <p>{page.connectionError}</p>
              <a href={page.path} aria-label={msg("dismissConnectionMessage")}>
                {msg("dismiss")}
              </a>
            </div>
          )}
          {page.operationId.startsWith("agent_access_") && (
            <Panel title={msg("youControlAgentAccess")}>
              <p>{msg("startFromYourApplicationConnectButtonToApprove")}</p>
              <p className="mt-3 text-sm text-muted-foreground">
                {msg("revokingBlocksFutureCredentialDeliveryAlreadyDeliveredProvider")}
              </p>
            </Panel>
          )}
          {page.operationId === "connection_list" && (
            <CustomerConnections
              base={base}
              csrf={page.csrf}
              connectors={page.connectionOptions ?? []}
              connections={items ?? []}
              nextHref={
                typeof object.next_cursor === "string"
                  ? `${page.path}?${new URLSearchParams({ ...page.query, cursor: object.next_cursor })}`
                  : undefined
              }
            />
          )}
          {page.operationId === "connection_read" && (
            <Panel
              title={msg("connectionAccess")}
              description={msg("reconnectToRestorePermissionOrRenewCredentialsFor")}
            >
              {typeof object.connector_id === "string" &&
                typeof object.id === "string" &&
                page.connectionOptions?.some((c) => c.id === object.connector_id) && (
                  <form method="post" action={`${base}/connections/${object.connector_id}/start`}>
                    <input type="hidden" name="_csrf" value={page.csrf} />
                    <input type="hidden" name="reconnect_id" value={object.id} />
                    <Button>{msg("reconnectAccount")}</Button>
                  </form>
                )}
              <p className="mt-3 break-words text-sm">
                {msg("providerGrantedScopes")}{" "}
                {Array.isArray(object.scopes)
                  ? object.scopes.map(String).join(", ")
                  : msg("unavailable")}
                {msg("applicationApprovalIsSeparate")}
              </p>
              <p className="mt-3 text-sm text-muted-foreground">
                {msg("disconnectStopsFutureCredentialDeliveryAlreadyDeliveredProvider")}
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
                aria-label={msg("dismissNotification")}
                onClick={() => setNotice("")}
              >
                <X size={16} />
              </button>
            </p>
          )}
          {organizationPath && (
            <nav className="context-tabs" aria-label={msg("organizationNavigation")}>
              <a href={base + "/organizations"}>{msg("allOrganizations")}</a>
              <a href={organizationPath}>{msg("overview")}</a>
              {localLinks
                .filter((l) => l.href !== organizationPath)
                .map((l) => (
                  <a key={l.href} href={l.href}>
                    {l.label === "me"
                      ? msg("yourRole")
                      : l.label.charAt(0).toUpperCase() + l.label.slice(1)}
                  </a>
                ))}
            </nav>
          )}
          {page.operationId === "organization_customer_list" &&
            !page.actions.some((action) => action.id === "organization_customer_create") && (
              <Panel title={msg("joinOrganization")}>
                <p>{msg("directoryDoesNotAllowCustomersToCreateOrganizations")}</p>
              </Panel>
            )}
          {content ? (
            content
          ) : page.operationId === "connection_list" ? null : items ? (
            <section className="console-table-panel customer-table-panel">
              <div className="table-toolbar">
                <div>
                  <strong>
                    {items.length}
                    {msg("onPage")}
                  </strong>
                  <p>{msg("filteringAppliesToLoadedResultsOnly")}</p>
                </div>
                {items.length > 0 && (
                  <Field className="table-search">
                    <FieldLabel className="sr-only" htmlFor="customer-page-search">
                      {msg("filterLoadedResults")}
                    </FieldLabel>
                    <div className="table-filter-control">
                      <Search size={16} aria-hidden="true" />
                      <Input
                        id="customer-page-search"
                        placeholder={msg("filterLoadedResultsPlaceholder")}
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
                      ? msg("noLinkedIdentities")
                      : msg("noItemsYet", { v0: workflow?.title.toLowerCase() ?? "records" })
                  }
                  description={
                    linked
                      ? msg("linkSignInProviderBelowToUseIt")
                      : page.operationId === "organization_customer_list"
                        ? page.actions.some(
                            (action) => action.id === "organization_customer_create",
                          )
                          ? msg("createOrganizationForYourTeamOrAskOrganization")
                          : msg("organizationsYouJoinByInvitationWillAppearHere")
                        : msg("newEntriesWillAppearHereWhenTheyAre")
                  }
                  icon={linked ? <Fingerprint size={25} /> : <Building2 size={25} />}
                />
              )}
              {typeof object.next_cursor === "string" && (
                <a
                  className="console-button"
                  href={`${page.path}?${new URLSearchParams({ ...page.query, cursor: object.next_cursor })}`}
                >
                  {msg("nextPage")}
                </a>
              )}
            </section>
          ) : security ? (
            <>
              {object.recent_authentication_required === true && (
                <Panel
                  title={msg("signInAgainToMakeSecurityChanges")}
                  description={msg("someChangesRequireRecentSignInReauthenticateBefore")}
                >
                  <a className="console-button" href={base + "/login"}>
                    {msg("signInAgain")}
                  </a>
                </Panel>
              )}
              <Panel
                title={msg("passkeys")}
                description={msg("useYourDeviceScreenLockPinOrBiometrics")}
              >
                <p>
                  {Number(object.passkey_count ?? 0)}
                  {msg("activePasskeys")} {Number(object.remaining_recovery_codes ?? 0)}
                  {msg("unspentRecoveryCodes")}
                </p>
                <a className="console-button" href={base + "/passkeys/manage"}>
                  {msg("managePasskeysAndRecovery")}
                </a>
              </Panel>
              <Panel
                title={msg("password")}
                description={
                  object.has_password === true
                    ? msg("passwordIsConfiguredForAccountUseSecureForm")
                    : Number(object.passkey_count ?? 0) > 0
                      ? msg("noPasswordIsConfiguredYourPasskeysAndSaved")
                      : msg("youDoNotHavePasswordConfiguredYouCan")
                }
              >
                <div className="heading-actions">{regular.map((a) => control(a))}</div>
              </Panel>
              <Panel
                title={msg("signInMethods")}
                description={msg("reviewExternalProvidersConnectedToYourAccountLinking")}
              >
                <a className="console-button" href={base + "/account/linked-identities"}>
                  {msg("manageLinkedIdentities")}
                </a>
              </Panel>
              <Panel
                title={msg("activeSessions")}
                description={msg("reviewYourSessionsAndRevokeAccessYouNo")}
              >
                <a className="console-button" href={base + "/account/sessions"}>
                  {msg("reviewSessions")}
                </a>
              </Panel>
            </>
          ) : (
            <Panel
              title={
                profile
                  ? msg("personalInformation")
                  : page.operationId === "customer_session"
                    ? msg("currentSession")
                    : msg("overview")
              }
            >
              <Value
                value={Object.fromEntries(
                  Object.entries(primary).map(([key, value]) => [
                    key === "identifier" ? "email_address" : key,
                    /(?:_at|_until)_seconds$/.test(key) && typeof value === "number"
                      ? (instantDate(value)?.toISOString() ?? "")
                      : value,
                  ]),
                )}
              />
            </Panel>
          )}
          {linked && (
            <Panel
              title={msg("connectSignInProvider")}
              description={msg("chooseProviderAndSignInToConfirmIt")}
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
                      <Button>
                        {msg("link")}
                        {provider.name}
                      </Button>
                    </form>
                  ))}
                </div>
              ) : (
                <p className="text-muted-foreground">
                  {msg("noProvidersAreAvailableForLinkingContactYour")}
                </p>
              )}
            </Panel>
          )}
          {page.operationId === "customer_sessions" && (
            <a className="console-button" href={base + "/account/session"}>
              {msg("viewCurrentSession")}
            </a>
          )}
          {!items && Object.keys(metadata).length > 0 && (
            <details className="console-panel">
              <summary className="cursor-pointer font-medium">
                {msg("accountAndSupportDetails")}
              </summary>
              <div className="mt-4">
                <Value value={metadata as Json} />
              </div>
            </details>
          )}
          {danger.length > 0 && (
            <Panel
              title={msg("manageAccess")}
              description={msg("theseActionsCanInterruptAccessReviewConfirmationBefore")}
            >
              <div className="heading-actions">{danger.map((a) => control(a))}</div>
            </Panel>
          )}
        </>
      )}
    </ConsoleShell>
  );
}
