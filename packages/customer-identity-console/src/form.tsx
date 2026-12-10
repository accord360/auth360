import { messageRef, localized, validationErrors, msg } from "@auth360/ui-localization";
import { ProviderRegistrationHelp } from "./provider-setup";
import { useState } from "react";
import { useForm } from "@tanstack/react-form";
import { z } from "zod";
import {
  Field,
  FieldLabel,
  FieldDescription,
  FieldError,
  Input,
  Button,
} from "@auth360/identity-core-ui";
import type { Action } from "./models";
export type Submit = (
  action: Action,
  body: Record<string, unknown>,
) => Promise<{ ok: boolean; error?: string; createdProviderId?: string }>;
const uuid = z.string().uuid();
function scalar(v: unknown) {
  return typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? String(v) : "";
}
function fieldSection(name: string): string {
  if (/redirect|origin|uri/.test(name)) return msg("urlsRedirects");
  if (/grant|authorization_code|client_credentials|refresh|pkce|token|dpop/.test(name))
    return msg("authenticationTokenPolicy");
  if (/scope|role|access|assignment|organization/.test(name)) return msg("accessPermissions");
  return msg("general");
}
const fieldCopy: Record<string, [string, string]> = localized({
  authorization_duration_seconds: [
    messageRef("approvalDurationSeconds"),
    messageRef("customerAcceptsOrDeclinesExactDurationUse1"),
  ],
  admission: [
    messageRef("applicationAdmission"),
    messageRef("assignedOnlyRequiresExplicitUserOrGroupAssignment"),
  ],
  display_name: [messageRef("displayName"), messageRef("nameShownOnPersonAccount")],
  identifier: [messageRef("emailAddress"), messageRef("emailAddressUsedForSignInAndAccount")],
  role: [
    messageRef("organizationRole"),
    messageRef("administratorsManageOrganizationMembersHaveOrdinaryMembershipOwnership"),
  ],
  status: [messageRef("status"), messageRef("chooseWhetherGroupIsAvailableForAccessAssignments")],
  permissions: [
    messageRef("administrativePermissions"),
    messageRef("selectActionsAdministratorMayPerformInChosenDirectory"),
  ],
  deployment_owner: [
    messageRef("deploymentOwner"),
    messageRef("grantAdministrationAcrossDeploymentDirectorySpecificGrantsMust"),
  ],
  identity_directory_id: [
    messageRef("identityDirectoryId"),
    messageRef("directoryGrantAppliesToLeaveEmptyForDeployment"),
  ],
  owner_id: [
    messageRef("ownerCustomerId"),
    messageRef("customerWhoWillOwnOrganizationRequiredWhenAdministrator"),
  ],
  new_owner_id: [
    messageRef("newOwnerCustomerId"),
    messageRef("existingActiveMemberWhoWillBecomeOrganizationOwner"),
  ],
  user_id: [messageRef("customerId"), messageRef("activeCustomerInIdentityDirectory")],
  role_id: [messageRef("roleId"), messageRef("roleToAssignFromDirectoryRoleCatalog")],
  slug: [
    messageRef("resourceNamespace"),
    messageRef("lowercaseNamespaceIdentifiesResourceInPermissionNames"),
  ],
  audience: [
    messageRef("audienceUrl"),
    messageRef("resourceApiAudienceTokensWillIdentifyUseHttps"),
  ],
  description: [messageRef("description"), messageRef("explainWhatScopeAllowsUsingUpTo1")],
  name: [messageRef("name"), messageRef("recognizableNameForYourTeam")],
  enabled: [messageRef("enabled"), messageRef("allowConfigurationToBeUsed")],
  token_endpoint_auth_method: [
    messageRef("applicationCredentials"),
    messageRef("publicAppsCannotKeepSecretServerApplicationsAuthenticate"),
  ],
  authorization_code: [
    messageRef("customerSignIn"),
    messageRef("allowCustomersToSignInThroughAuthorizationCode"),
  ],
  client_credentials: [
    messageRef("machineToMachineAccess"),
    messageRef("allowApplicationToAccessApisWithoutSignedIn"),
  ],
  refresh_token: [
    messageRef("refreshTokens"),
    messageRef("allowSessionsToObtainNewAccessTokensUsing"),
  ],
  require_pkce: [messageRef("requirePkce"), messageRef("requiredForInteractiveSignInKeepEnabled")],
  require_dpop: [
    messageRef("requireProofOfPossession"),
    messageRef("bindTokensToClientHeldKeyUsingDpop"),
  ],
  redirect_uris: [
    messageRef("redirectUrls"),
    messageRef("exactUrlsWhereYourApplicationReceivesSignIn"),
  ],
  post_logout_redirect_uris: [
    messageRef("signOutRedirectUrls"),
    messageRef("approvedDestinationsAfterCustomerSignsOut"),
  ],
  oidc_scopes: [
    messageRef("identityScopes"),
    messageRef("requestOpenidForIdentityTokensAddEmailOr"),
  ],
  scope_ids: [
    messageRef("resourceScopeIds"),
    messageRef("enterResourceScopeIdsFromDirectoryScopeCatalog"),
  ],
  require_organization: [
    messageRef("requireOrganizationMembership"),
    messageRef("requireCustomerToSelectOrganizationTheyBelongTo"),
  ],
  signup_policy: [
    messageRef("signupPolicy"),
    messageRef("openSignupAllowsSelfRegistrationInvitationOnlyRequires"),
  ],
  allow_agent_delegation: [
    messageRef("connectedAppsAndAgentAccess"),
    messageRef("allowCustomersToConnectPersonalServicesAndExplicitly"),
  ],
  allow_organization_creation: [
    messageRef("customerOrganizationCreation"),
    messageRef("allowCustomersToCreateTheirOwnOrganizations"),
  ],
  issuer: [messageRef("issuerUrl"), messageRef("exactIssuerUrlSuppliedByYourIdentityProvider")],
  connector_id: [
    messageRef("connectedAppId"),
    messageRef("connectedServiceConfiguredInDirectoryAddMoreServices"),
  ],
  scope_id: [
    messageRef("actionScopeId"),
    messageRef("existingEnabledResourceScopeAlreadyAllowedForApplication"),
  ],
  client_id: [
    messageRef("clientId"),
    messageRef("applicationIdentifierRegisteredWithYourIdentityProvider"),
  ],
  kind: [messageRef("providerType"), messageRef("chooseServiceCustomersWillUseToSignIn")],
});
/** Human-readable labels preserve the API wire values. */
export function optionLabel(name: string, value: string): string {
  const labels: Record<string, Record<string, string>> = localized({
    signup_policy: {
      open: messageRef("openSignup"),
      invite_only: messageRef("invitationOnly"),
      closed: messageRef("closed"),
    },
    kind: {
      google: messageRef("google"),
      microsoft: messageRef("microsoft"),
      oidc: messageRef("openidConnectOidc"),
    },
    role: { admin: messageRef("administrator"), member: messageRef("member") },
    token_endpoint_auth_method: {
      none: messageRef("publicApplicationNoClientSecret"),
      client_secret_basic: messageRef("serverApplicationClientSecret"),
    },
    oidc_scopes: {
      openid: messageRef("openidIdentityToken"),
      profile: messageRef("profileBasicProfileInformation"),
      email: messageRef("emailEmailAddress"),
    },
  });
  if (labels[name]?.[value]) return labels[name][value];
  if (name === "permissions") {
    const [resource, verb] = value.split(".");
    return msg("adjacentTextParts", {
      v0: verb === "read" ? "View" : "Manage",
      v1: resource.replaceAll("_", " "),
    });
  }
  return value.replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());
}
export function itemOptions(field: FieldSpec): readonly string[] | undefined {
  const items = field.items as { enum?: unknown } | null;
  return Array.isArray(items?.enum) && items.enum.every((v) => typeof v === "string")
    ? items.enum
    : undefined;
}
export function submitLabel(action: Action): string {
  return /update|^update$/.test(action.id) ? msg("saveChanges") : action.label;
}
export function actionDescription(action: Action): string {
  if (action.id === "agent_binding_create" && action.defaults.expected_revision)
    return msg("updateServiceRequestedApprovalPeriodAndPermissionsExisting");
  if (action.id === "agent_binding_create")
    return msg("chooseConnectedServiceItsSupportedActionScopeIs");
  if (action.id === "provider_create") return msg("step1RegisterProviderNextAddItsClient");
  if (action.id === "provider_update") return msg("enableSignInOnlyAfterSavingClientSecret");
  if (action.id === "update_settings")
    return msg("controlCustomerSignupAndWhetherCustomersCanCreate");
  if (action.id === "update") return msg("changeDirectoryNameAndCustomerSignupPolicy");
  if (/update_member/.test(action.id)) return msg("chooseMemberRoleWithinOrganization");
  if (/invite/.test(action.id)) return msg("sendInvitationToRecipientEmailAddress");
  if (/grant/.test(action.id))
    return msg("chooseDeploymentOwnershipOrDirectorySpecificAdministrativePermissions");
  if (/profile|customer_update/.test(action.id)) return msg("updateDisplayNameShownOnAccount");
  if (/group_update/.test(action.id)) return msg("updateGroupNameAndWhetherItCanParticipate");
  if (/role_update/.test(action.id)) return msg("updateRoleNameAvailabilityAndResourceScopes");
  if (/scope/.test(action.id)) return msg("describePermissionScopeGrantsAndWhetherItIs");
  if (/organization.*update/.test(action.id)) return msg("updateOrganizationDisplayName");
  if (/create/.test(action.id))
    return msg("enterDetailsForAction", { v0: action.label.toLowerCase() });
  return msg("reviewDetailsThenChooseAction", { v0: submitLabel(action) });
}
export interface FieldSpec {
  name: string;
  label: string;
  description: string;
  type: string | readonly string[];
  format: string | null;
  options: readonly string[] | null;
  required: boolean;
  items: unknown;
  secret: boolean;
}
export interface Operation {
  id: string;
  path: string;
  method: string;
  params: readonly string[];
  query: readonly string[];
  fields: readonly FieldSpec[];
  native: boolean;
}
export function fieldType(field: FieldSpec): string {
  return typeof field.type === "string"
    ? field.type
    : (field.type.find((v) => v !== "null") ?? "string");
}
export function bodySchema(op: Operation) {
  const fields: Record<string, z.ZodType> = {};
  for (const field of op.fields) {
    let schema: z.ZodType;
    const type = fieldType(field);
    if (type === "boolean") schema = field.name === "require_pkce" ? z.literal(true) : z.boolean();
    else if (type === "integer") schema = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
    else if (type === "array") {
      const options = itemOptions(field);
      schema = z
        .array(options?.length ? z.enum(options as [string, ...string[]]) : z.string().max(2048))
        .max(100);
    } else
      schema =
        field.format === "uuid"
          ? uuid
          : z
              .string()
              .min(field.required ? 1 : 0)
              .max(4096);
    if (field.options?.length) schema = z.enum(field.options as [string, ...string[]]);
    if (!field.required)
      schema = z.preprocess((v) => (v === "" ? undefined : v), schema.optional().nullable());
    fields[field.name] = schema;
  }
  return z.object(fields).strict();
}
export function EditForm({
  action,
  op,
  onSubmit,
  onDone,
  reloadHref,
}: {
  action: Action;
  op: Operation;
  onSubmit: Submit;
  onDone: (result: { createdProviderId?: string }) => void;
  reloadHref: string;
}) {
  if (action.id === "agent_binding_create")
    op = { ...op, fields: op.fields.filter((field) => field.name !== "scope_id") };
  const [error, setError] = useState<string>();
  const initial: Record<string, unknown> = {};
  for (const f of op.fields)
    initial[f.name] =
      action.defaults[f.name] ??
      (fieldType(f) === "boolean"
        ? f.name === "require_pkce"
        : fieldType(f) === "array"
          ? []
          : fieldType(f) === "integer"
            ? f.required
              ? 0
              : ""
            : "");
  const form = useForm({
    defaultValues: initial,
    validators: { onSubmit: bodySchema(op) },
    onSubmit: async ({ value }) => {
      const result = await onSubmit(action, value);
      if (result.ok) onDone(result);
      else setError(result.error);
    },
  });
  const complex = /client_(create|update)|provider_(create|update)/.test(action.id);
  const sections = [
    msg("general"),
    msg("urlsRedirects"),
    msg("authenticationTokenPolicy"),
    msg("accessPermissions"),
  ].filter((section) =>
    op.fields.some(
      (f) =>
        !["expected_revision", "snapshot"].includes(f.name) &&
        (complex ? fieldSection(f.name) : msg("general")) === section,
    ),
  );
  return (
    <form
      className="grid gap-5 my-5"
      onSubmit={(e) => {
        e.preventDefault();
        void form.handleSubmit();
      }}
    >
      {/client_(create|update)/.test(action.id) && (
        <div className="form-guidance">
          <h3>{msg("connectYourApplication")}</h3>
          <p>{msg("chooseApplicationTypeRegisterExactRedirectUrlsThen")}</p>
        </div>
      )}
      {action.id === "provider_create" && (
        <form.Subscribe selector={(state) => state.values.kind}>
          {(kind) => <ProviderRegistrationHelp kind={kind} />}
        </form.Subscribe>
      )}
      {sections.map((section) => (
        <fieldset key={section} className="form-section">
          {complex && <legend>{section}</legend>}
          {op.fields
            .filter(
              (f) =>
                !["expected_revision", "snapshot"].includes(f.name) &&
                (complex ? fieldSection(f.name) : msg("general")) === section,
            )
            .sort((a, b) => (a.name === "name" ? -1 : b.name === "name" ? 1 : 0))
            .map((f) => (
              <form.Field key={f.name} name={f.name}>
                {(field) => (
                  <Field
                    data-section={fieldSection(f.name)}
                    data-invalid={field.state.meta.errors.length > 0}
                  >
                    <FieldLabel htmlFor={`${action.id}-${f.name}`}>
                      {f.name === "subject_id"
                        ? op.id.includes("groups")
                          ? msg("groupId")
                          : msg("customerId")
                        : action.id.startsWith("agent_") && f.name === "client_id"
                          ? msg("applicationId")
                          : (fieldCopy[f.name]?.[0] ?? f.label)}
                    </FieldLabel>
                    {action.choices?.[f.name] ? (
                      <select
                        id={`${action.id}-${f.name}`}
                        aria-describedby={`${action.id}-${f.name}-description ${action.id}-${f.name}-error`}
                        aria-invalid={field.state.meta.errors.length > 0}
                        onBlur={field.handleBlur}
                        value={scalar(field.state.value)}
                        onChange={(e) => field.handleChange(e.target.value)}
                        className="border rounded px-3 py-2"
                        disabled={action.id === "agent_update"}
                      >
                        <option value="">{msg("choose")}</option>
                        {action.choices[f.name].map((choice) => (
                          <option key={choice.id} value={choice.id}>
                            {choice.name}
                          </option>
                        ))}
                      </select>
                    ) : fieldType(f) === "boolean" ? (
                      <select
                        id={`${action.id}-${f.name}`}
                        aria-describedby={`${action.id}-${f.name}-description ${action.id}-${f.name}-error`}
                        aria-invalid={field.state.meta.errors.length > 0}
                        onBlur={field.handleBlur}
                        value={scalar(field.state.value)}
                        onChange={(e) => field.handleChange(e.target.value === "true")}
                        className="border rounded px-3 py-2"
                      >
                        {f.name !== "require_pkce" && <option value="false">{msg("no")}</option>}
                        <option value="true">{msg("yes")}</option>
                      </select>
                    ) : f.options?.length ? (
                      <select
                        id={`${action.id}-${f.name}`}
                        aria-describedby={`${action.id}-${f.name}-description ${action.id}-${f.name}-error`}
                        aria-invalid={field.state.meta.errors.length > 0}
                        onBlur={field.handleBlur}
                        value={scalar(field.state.value)}
                        onChange={(e) => field.handleChange(e.target.value)}
                        className="border rounded px-3 py-2"
                      >
                        <option value="">{msg("choose")}</option>
                        {f.options.map((v) => (
                          <option key={v} value={v}>
                            {optionLabel(f.name, v)}
                          </option>
                        ))}
                      </select>
                    ) : itemOptions(f)?.length ? (
                      <select
                        multiple
                        size={Math.min(itemOptions(f)!.length, 7)}
                        id={`${action.id}-${f.name}`}
                        aria-describedby={`${action.id}-${f.name}-description ${action.id}-${f.name}-error`}
                        aria-invalid={field.state.meta.errors.length > 0}
                        onBlur={field.handleBlur}
                        className="border rounded px-3 py-2"
                        value={field.state.value as string[]}
                        onChange={(e) =>
                          field.handleChange(
                            Array.from(e.target.selectedOptions, (option) => option.value),
                          )
                        }
                      >
                        {itemOptions(f)!.map((value) => (
                          <option key={value} value={value}>
                            {optionLabel(f.name, value)}
                          </option>
                        ))}
                      </select>
                    ) : fieldType(f) === "array" ? (
                      <textarea
                        id={`${action.id}-${f.name}`}
                        aria-describedby={`${action.id}-${f.name}-description ${action.id}-${f.name}-error`}
                        className="border rounded p-3"
                        value={(field.state.value as string[]).join("\n")}
                        onChange={(e) =>
                          field.handleChange(e.target.value.split("\n").filter(Boolean))
                        }
                      />
                    ) : (
                      <Input
                        id={`${action.id}-${f.name}`}
                        aria-describedby={`${action.id}-${f.name}-description ${action.id}-${f.name}-error`}
                        value={scalar(field.state.value ?? "")}
                        type={fieldType(f) === "integer" ? "number" : "text"}
                        onBlur={field.handleBlur}
                        onChange={(e) =>
                          field.handleChange(
                            fieldType(f) === "integer" ? Number(e.target.value) : e.target.value,
                          )
                        }
                        aria-invalid={field.state.meta.errors.length > 0}
                      />
                    )}
                    <FieldDescription id={`${action.id}-${f.name}-description`}>
                      {f.name === "subject_id"
                        ? msg("enterIdOfAssignmentTargetInIdentityDirectory")
                        : f.name === "name" && op.id.includes("scope")
                          ? msg("shortAsciiPermissionNameWithinResourceNamespace")
                          : action.id.startsWith("agent_") && f.name === "client_id"
                            ? msg("confidentialInteractiveApplicationWithClientSecretAndExact")
                            : (fieldCopy[f.name]?.[1] ?? f.description)}
                      {itemOptions(f)?.length
                        ? msg("selectMultipleWithCommandCtrlOrShiftAnd")
                        : fieldType(f) === "array"
                          ? msg("enterOneValuePerLine")
                          : ""}
                    </FieldDescription>
                    <FieldError
                      id={`${action.id}-${f.name}-error`}
                      errors={validationErrors(
                        field.state.meta.errors.map((e) => ({
                          message: typeof e === "string" ? e : (e as { message?: string })?.message,
                        })),
                      )}
                    />
                  </Field>
                )}
              </form.Field>
            ))}
        </fieldset>
      ))}
      {error && (
        <div role="alert" className="form-error">
          <p>{error}</p>
          <a href={reloadHref}>{msg("reloadCurrentData")}</a>
        </div>
      )}
      <form.Subscribe selector={(s) => s.isSubmitting}>
        {(pending) => (
          <Button type="submit" disabled={pending}>
            {pending ? msg("saving") : submitLabel(action)}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
