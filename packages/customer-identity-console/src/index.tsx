import { sourceText, msg } from "@auth360/ui-localization";
import { LocaleControls } from "@auth360/ui-localization/controls";
import { ViewerInstant } from "@auth360/ui-localization/instant";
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
  })[sourceText(name)] ?? ChevronDown;
const groupFor = (name: string) =>
  [msg("directories"), msg("administrators")].includes(name)
    ? msg("deployment")
    : [msg("groups"), msg("roles"), msg("resources"), msg("scopeCatalog")].includes(name)
      ? msg("authorization")
      : [msg("identityProviders"), msg("authenticationMethods")].includes(name)
        ? msg("authentication")
        : [msg("signingKeys"), msg("auditLog"), msg("accessHistory")].includes(name)
          ? msg("security")
          : [msg("directorySettings")].includes(name)
            ? msg("configuration")
            : msg("directoryWorkspace");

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
    setNotice(msg("changesSaved"));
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
        <span className="eyebrow">{msg("identityDirectory")}</span>
        {page.directory ? (
          readOnlyShell ? (
            <strong>{page.directoryName ?? msg("currentDirectory")}</strong>
          ) : (
            <DirectorySwitcher page={page} adminBase={routes.admin} />
          )
        ) : (
          <strong>{msg("deploymentWorkspace")}</strong>
        )}
        <a href={`${routes.admin}/identity-directories`}>
          {page.directory ? msg("viewAllDirectories") : msg("manageYourIdentityService")}
          <ArrowRight size={12} />
        </a>
      </div>
      <nav aria-label={msg("mainNavigation")} className="console-nav">
        {[
          msg("deployment"),
          msg("authentication"),
          msg("directoryWorkspace"),
          msg("authorization"),
          msg("security"),
          msg("configuration"),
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
        name={page.accountName ?? msg("administrator")}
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
      headerActions={
        readOnlyShell ? (
          <LocaleControls
            action={`${routes.native.replace(/\/native$/, "")}/locale`}
            returnTo={page.path}
          />
        ) : (
          <AppearanceControls
            page={page}
            language={
              <LocaleControls
                action={`${routes.native.replace(/\/native$/, "")}/locale`}
                returnTo={page.path}
              />
            }
          />
        )
      }
      productName={msg("customerIdentity")}
      brandIcon={routes.native.replace(/\/native$/, "") + "/favicon.svg"}
      brandHref={`${routes.admin}/identity-directories`}
      sidebar={sidebar}
      breadcrumb={<span>{page.directoryName ?? msg("workspace")}</span>}
    >
      <div className="page-heading">
        <div>
          <p className="eyebrow">
            {page.directory ? msg("directoryWorkspace") : msg("customerIdentitySentenceCase")}
          </p>
          <h1>{fullAction ? fullAction.label : heading}</h1>
          <p className="page-description">
            {fullAction
              ? actionDescription(fullAction)
              : page.selectedProvider
                ? msg("manageProviderCredentialConfigurationsAndApplicationPermissions")
                : (workflow?.description ?? msg("manageYourIdentityConfiguration"))}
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
              {msg("openCustomerLogin")}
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
          title={msg("permanentlyDeleted")}
          description={msg("newAccessIsBlockedAuditHistoryIsRetained")}
        >
          {page.operationId === "connector_read" && (
            <p>
              {text(obj.cleanup_pending)}
              {msg("providerCleanupsPending")}
              {text(obj.cleanup_unsupported)}
              {msg("inlineUnsupported")}
              {text(obj.cleanup_unconfirmed)}
              {msg("unconfirmedPendingCleanupIsRetriedForUpTo")}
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
            aria-label={msg("dismissNotification")}
            onClick={() => setNotice("")}
          >
            <X size={16} />
          </button>
        </p>
      )}
      {localLinks.length > 0 && (
        <nav className="context-tabs" aria-label={msg("resourceNavigation")}>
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
            {msg("inlineBackTo")}
            {workflow?.title.toLowerCase() ?? heading.toLowerCase()}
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
              {msg("cancel")}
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
              <Button>{msg("applyFilter")}</Button>
            </form>
          )}
          {!content && <ApplicationAuthentication page={page} nativeBase={routes.native} />}
          <IntegrationRelationships page={page} />
          {["settings", "provider_list", "provider_read"].includes(page.operationId) &&
            page.navigation.some((link) => link.label === "Authentication methods") && (
              <Panel
                title={msg("customerSignInMethods")}
                description={msg("managePasswordAndPasskeyAvailabilityOnDedicatedAuthentication")}
              >
                <a
                  className="console-button"
                  href={
                    page.navigation.find((link) => link.label === "Authentication methods")!.href
                  }
                >
                  {msg("authenticationMethods")}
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
                  <strong>
                    {items.length}
                    {msg("onPage")}
                  </strong>
                  <span>{msg("resultsAreLoadedInPagesOfUpTo")}</span>
                </div>
                {items.length > 0 && (
                  <Field className="table-search">
                    <FieldLabel className="sr-only" htmlFor="page-search">
                      {msg("filterLoadedResults")}
                    </FieldLabel>
                    <div className="table-filter-control">
                      <Search size={16} aria-hidden="true" />
                      <Input
                        id="page-search"
                        placeholder={msg("filterLoadedResultsPlaceholder")}
                        value={search}
                        onChange={(e) => setSearch(e.target.value)}
                      />
                    </div>
                  </Field>
                )}
              </div>
              {items.length === 0 ? (
                <Empty
                  title={msg("noItemsYet", { v0: workflow?.title.toLowerCase() ?? "items" })}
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
                <span>{msg("filteringAppliesToLoadedResultsOnly")}</span>
                {typeof obj.next_cursor === "string" && (
                  <a
                    className="console-button"
                    href={`${page.path}?${new URLSearchParams({ ...page.query, cursor: obj.next_cursor })}`}
                  >
                    {msg("nextPage")}
                    <ArrowRight size={14} />
                  </a>
                )}
                {page.query.cursor && <a href={page.path}>{msg("firstPage")}</a>}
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
                    {msg("integrationSetupGuide")}
                  </summary>
                  <Panel
                    title={msg("setupReference")}
                    description={msg("registrationNamesSoftwareActorCustomerMustStillApprove")}
                  >
                    <ol className="list-decimal pl-5 space-y-2">
                      <li>{msg("guidedCreationFlowProvisionsConfidentialOauthClientWith")}</li>
                      <li>
                        {msg("selectedProviderScopesBecomeApplicationAllowanceAssignCustomers")}
                      </li>
                      <li>{msg("enableDirectoryConnectedAppPolicyAndConfigureEach")}</li>
                      <li>{msg("startConnectFromAgentApplicationCustomerConnectsTheir")}</li>
                    </ol>
                    <p className="mt-3">{msg("addMultipleServicesToAgentEachServiceRequires")}</p>
                  </Panel>
                </details>
              )}
              {page.operationId === "connector_read" && obj.retired !== true && (
                <Panel
                  title={msg("setUpConnectedService")}
                  description={msg("connectorConfiguresProviderOauthAuthorizationAndExactUpstream")}
                >
                  {typeof obj.connected_app_id === "string" && (
                    <a
                      className="inline-flex mb-4 text-sm text-primary hover:underline"
                      href={`${base}/connectors/apps/${obj.connected_app_id}`}
                    >
                      {msg("viewConnectedAppConfigurations")}
                    </a>
                  )}
                  <p className="mb-4">
                    {msg("inlineProviderScopes")}{" "}
                    {Array.isArray(obj.scopes)
                      ? obj.scopes.map(String).join(", ")
                      : msg("notConfigured")}
                    {msg("applicationsImplementProviderToolsCustomerConsentAndBackend")}
                  </p>
                  <ol className="grid gap-4 list-decimal pl-5">
                    <li>{msg("registerConfidentialOauthApplicationWithServiceKeepConnection")}</li>
                    <li>{msg("registerCallbackUrlBelowExactlyIncludingItsPort")}</li>
                    <li>{msg("configureItsConsentScreenPkceS256Refresh")}</li>
                    <li>{msg("useConfigureConnectorToEnterClientIdAnd")}</li>
                    <li>{msg("createAgentAndSelectServiceThenTestFrom")}</li>
                  </ol>
                  {typeof obj.callback_url === "string" && <CopyValue value={obj.callback_url} />}
                  <p>{msg("customersApproveProviderPermissionsAndAgentPermissionsSeparately")}</p>
                </Panel>
              )}
              {page.operationId === "admin_resource_read" &&
                typeof obj.connector_id === "string" && (
                  <Panel
                    title={msg("connectedApp")}
                    description={msg("legacyResourceWasGeneratedForRetiredConnectedService")}
                  >
                    <a
                      className="console-button"
                      href={`${page.path.split("/resource-servers")[0]}/connectors/${obj.connector_id}`}
                    >
                      {msg("viewConnectedApp")}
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
                title={msg("manageConfiguration")}
                description={msg("changesApplyToResourceOnly")}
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
              title={msg("lifecycleAccess")}
              description={msg("theseActionsCanAffectAccessReviewConfirmationBefore")}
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
    ? msg("openSignup")
    : value === "invite_only"
      ? msg("invitationOnly")
      : value === "closed"
        ? msg("closed")
        : msg("unavailable");

function emptyDescription(operation: string, canCreate: boolean): string {
  if (!canCreate)
    return operation === "audit_events"
      ? msg("recordedActivityWillAppearHereAsCustomersSign")
      : msg("thereAreNoRecordsOnPageRecordsAppear");
  return (
    (
      {
        list: msg("createYourFirstDirectoryToKeepItsCustomers"),
        admin_customer_list: msg("inviteYourFirstCustomerOrCreateTestAccount"),
        organization_admin_list: msg("createOrganizationToBringCustomerTeamAndIts"),
        admin_client_list: msg("registerYourApplicationToConfigureSignInRedirect"),
        provider_list: msg("connectIdentityProviderToOfferCustomersAnotherWay"),
        admin_group_list: msg("createGroupToOrganizeCustomersAndManageTheir"),
        admin_role_list: msg("createRoleToDefineReusableSetOfApplication"),
        admin_resource_list: msg("addProtectedApiThenDefineScopesYourApplications"),
        signing_list: msg("stageSigningKeyThenReviewAndActivateIt"),
        administrator_list: msg("inviteAdministratorToHelpManageIdentityService"),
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
        {msg("manage")}
        {name.toLowerCase()}
        <ArrowRight size={14} />
      </a>
    ) : null;
  };
  const onboarding =
    object.signup_policy === "open"
      ? msg("openSignupIsEnabledRegisterDedicatedTestCustomer")
      : object.signup_policy === "invite_only"
        ? msg("registrationIsInvitationOnlyInviteDedicatedTestCustomer")
        : object.signup_policy === "closed"
          ? msg("publicRegistrationIsClosedProvisionDedicatedTestCustomer")
          : msg("checkDirectorySettingsForCurrentSignupPolicyBefore");
  return (
    <Panel
      title={msg("testYourAuthenticationExperience")}
      description={msg("walkThroughCustomerSignInAndOrganizationAccess")}
    >
      <p className="panel-note">
        <CircleHelp size={16} />
        {msg("theseAreManualChecksNotAutomatedTestResults")}
      </p>
      <details className="auth-testing-guide">
        <summary>
          {msg("customerAndOrganizationTestGuide")}
          <ChevronDown size={16} />
        </summary>
        <ol className="auth-test-steps">
          <li>
            <h3>{msg("prepareTestCustomer")}</h3>
            <p>{onboarding}</p>
            <p>
              <strong>{msg("expected")}</strong>
              {msg("customerAccountIsActiveInDirectoryAndCan")}
            </p>
            {link(msg("customers"))}
            {link(msg("directorySettings"))}
          </li>
          <li>
            <h3>{msg("tryCustomerSignIn")}</h3>
            <p>{msg("copyCustomerLoginLinkAndOpenItIn")}</p>
            <div className="test-login-link">
              <a href={login} target="_blank" rel="noreferrer">
                {msg("openTestCustomerLogin")}
                <ArrowUpRight size={14} />
              </a>
              <CopyLoginLink path={login} />
            </div>
            <p>
              <strong>{msg("expected")}</strong>
              {msg("validCredentialsOpenCustomerAccountIncorrectCredentialsAre")}
            </p>
          </li>
          <li>
            <h3>{msg("testOrganizationJourney")}</h3>
            <p>
              {object.allow_organization_creation === true
                ? msg("customerMayCreateOrganizationInCustomerPortalYou")
                : object.allow_organization_creation === false
                  ? msg("customerOrganizationCreationIsDisabledProvisionOrganizationFrom")
                  : msg("checkDirectorySettingsToSeeWhetherCustomersMay")}{" "}
              {msg("addOrInviteSecondTestCustomerAndComplete")}
            </p>
            <p>
              <strong>{msg("expected")}</strong>
              {msg("membersCanAccessTheirOrganizationNonMemberCannot")}
            </p>
            {link(msg("organizations"))}
          </li>
          <li>
            <h3>{msg("verifySignInFromYourApplication")}</h3>
            <p>{msg("registerYourApplicationExactCallbackUrlEnableIts")}</p>
            <p>
              <strong>{msg("expected")}</strong>
              {msg("intendedCustomerCanUseApplicationUnderItsConfigured")}
            </p>
            {link(msg("applications"))}
            {link(msg("roles"))}
          </li>
          <li>
            <h3>{msg("reviewAndCleanUp")}</h3>
            <p>{msg("reviewRecordedSignInAndAdministrationEventsIn")}</p>
            {link(msg("auditLog"))}
          </li>
        </ol>
      </details>
    </Panel>
  );
}
/** Resolve the origin only on interaction so alternate hosts and SSR remain safe. */
function CopyLoginLink({ path }: { path: string }) {
  const [message, setMessage] = useState(msg("copyLoginLink"));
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
          <span>{msg("directoryStatus")}</span>
          <StatusBadge value={text(object.status)} />
        </div>
        <div>
          <span>{msg("customerRegistration")}</span>
          <strong>{policyLabel(object.signup_policy)}</strong>
        </div>
        <div>
          <span>{msg("organizations")}</span>
          <strong>
            {object.allow_organization_creation
              ? msg("customerCreationEnabled")
              : msg("managedByAdministrators")}
          </strong>
        </div>
      </div>
      {object.status === "retired" && (
        <Panel title={msg("directoryPermanentlyRetired")}>
          <p>{msg("directoryCannotBeEnabledOrEditedAgainCustomer")}</p>
        </Panel>
      )}
      {object.status === "disabled" && (
        <p className="panel-note">
          {msg("directoryIsDisabledAdministratorWithDirectoryWritePermission")}
        </p>
      )}
      <AuthenticationGuide page={page} object={object} customerBase={customerBase} />
      <ProtocolPanel page={page} />
      <Panel
        title={msg("setUpYourCustomerExperience")}
        description={msg("configureEachBuildingBlockBeforeConnectingYourApplication")}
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
                      ? msg("registerApplicationAndConfigureItsRedirectUrlsAnd")
                      : p.label === "Identity providers"
                        ? msg("connectExternalSignInMethodsForYourCustomers")
                        : msg("configureSigningCustodyAndManageKeysForIssued")}
                  </p>
                  <span className="setup-state">
                    {p.state === "forbidden"
                      ? msg("requiresAdditionalPermission")
                      : p.state === "unavailable"
                        ? msg("statusTemporarilyUnavailable")
                        : count
                          ? msg("configurationAvailable")
                          : msg("noConfigurationYet")}
                  </span>
                  {p.state !== "forbidden" && (
                    <a href={p.href}>
                      {msg("manage")}
                      {p.label.toLowerCase()}
                      <ArrowRight size={14} />
                    </a>
                  )}
                </div>
              );
            })}
        </div>
        <p className="panel-note">
          <CircleHelp size={14} />
          {msg("configurationPresenceDoesNotGuaranteeTokenIssuanceReadiness")}
        </p>
      </Panel>
      {activity && (
        <Panel
          title={msg("recentActivity")}
          description={msg("latestAvailableEventsForDirectory")}
          action={
            activity.state !== "forbidden" ? (
              <a href={activity.href}>
                {"View audit log"}
                <ArrowUpRight size={13} />
              </a>
            ) : undefined
          }
        >
          {activity.state !== "available" ? (
            <p className="panel-note">
              {activity.state === "forbidden"
                ? msg("auditPermissionIsRequiredToViewActivity")
                : msg("activityIsTemporarilyUnavailable")}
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
                          {(() => {
                            const value = r.created_at ?? r.occurred_at ?? r.occurred_at_seconds;
                            return typeof value === "string" || typeof value === "number" ? (
                              <ViewerInstant value={value} />
                            ) : (
                              "—"
                            );
                          })()}
                        </small>
                      </div>
                    </div>
                  );
                })}
              {Array.isArray(record(activity.data).items) &&
                (record(activity.data).items as Json[]).length === 0 && (
                  <p>{msg("noRecordedActivityYet")}</p>
                )}
            </div>
          )}
        </Panel>
      )}
      <Panel title={msg("directoryDetails")}>
        <dl className="detail-fields">
          <div>
            <dt>{msg("directoryId")}</dt>
            <dd>
              {page.directory}
              <CopyValue value={page.directory!} />
            </dd>
          </div>
          <div>
            <dt>{msg("issuer")}</dt>
            <dd>
              {text(object.issuer)}
              {typeof object.issuer === "string" && <CopyValue value={object.issuer} />}
            </dd>
          </div>
        </dl>
        <a className="text-link" href={`${base}/settings`}>
          {msg("manageRegistrationPolicies")}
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
      title={msg("protocolReadiness")}
      description={msg("currentCapabilitiesReportedByIdentityApi")}
    >
      <p className="panel-note">{msg("googleAndOtherExternalProvidersSignCustomersIn")}</p>
      <div className="readiness-checks">
        {p.checks?.map((check) => (
          <section key={check.title}>
            <h3>{check.title}</h3>
            <p>{check.message}</p>
            {check.title === "Signing keys" ? (
              <p>{msg("stageEs256SigningKeyThenActivateIt")}</p>
            ) : (
              <p>{msg("forCustomerSignInEnableAuthorizationCodeWith")}</p>
            )}
            {check.href && (
              <a className="text-link" href={check.href}>
                {msg("review")}
                {check.title.toLowerCase()}
                <ArrowRight size={14} />
              </a>
            )}
          </section>
        ))}
      </div>
      {p.state === "unavailable" ? (
        <p className="panel-note">
          {msg("readinessIsUnavailableVerifySigningConfigurationAndService")}
        </p>
      ) : (
        <>
          <p className="readiness-state">
            {p.tokenEndpoint
              ? msg("readyToIssueTokensForSupportedFlowsBelow")
              : msg("notReadyToIssueTokensReviewSetupChecks")}
          </p>
          <div className="value-list">
            {p.grants.map((g) => (
              <span key={g}>{g}</span>
            ))}
          </div>
          {p.issuer && (
            <dl className="detail-fields">
              <div>
                <dt>{msg("discoveryUrl")}</dt>
                <dd>
                  {p.issuer}/.well-known/openid-configuration
                  <CopyValue value={`${p.issuer}/.well-known/openid-configuration`} />
                </dd>
              </div>
              {p.authorizationEndpoint && (
                <div>
                  <dt>{msg("authorizationEndpoint")}</dt>
                  <dd>
                    {p.authorizationEndpoint}
                    <CopyValue value={p.authorizationEndpoint} />
                  </dd>
                </div>
              )}
              {p.tokenEndpoint && (
                <div>
                  <dt>{msg("tokenEndpoint")}</dt>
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
