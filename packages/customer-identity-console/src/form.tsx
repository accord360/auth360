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
  if (/redirect|origin|uri/.test(name)) return "URLs & redirects";
  if (/grant|authorization_code|client_credentials|refresh|pkce|token|dpop/.test(name))
    return "Authentication & token policy";
  if (/scope|role|access|assignment|organization/.test(name)) return "Access & permissions";
  return "General";
}
const fieldCopy: Record<string, [string, string]> = {
  authorization_duration_seconds: [
    "Approval duration (seconds)",
    "The customer accepts or declines this exact duration. Use 1–86,400 seconds, within the customer session's remaining lifetime. Saved service connections last separately.",
  ],
  admission: [
    "Application admission",
    "Assigned only requires explicit user or group assignment. Verified directory members allows verified active customers to sign in to an OIDC-only application; it grants no API scopes or management permissions.",
  ],
  display_name: ["Display name", "The name shown on this person's account."],
  identifier: ["Email address", "The email address used for sign-in and account invitations."],
  role: [
    "Organization role",
    "Administrators manage the organization. Members have ordinary membership; ownership is transferred separately.",
  ],
  status: ["Status", "Choose whether this group is available for access assignments."],
  permissions: [
    "Administrative permissions",
    "Select the actions this administrator may perform in the chosen directory. Leave empty for deployment ownership.",
  ],
  deployment_owner: [
    "Deployment owner",
    "Grant administration across this deployment. Directory-specific grants must leave this disabled.",
  ],
  identity_directory_id: [
    "Identity directory ID",
    "The directory this grant applies to. Leave empty for deployment ownership.",
  ],
  owner_id: [
    "Owner customer ID",
    "The customer who will own this organization. Required when an administrator creates it.",
  ],
  new_owner_id: [
    "New owner customer ID",
    "An existing active member who will become the organization's owner.",
  ],
  user_id: ["Customer ID", "An active customer in this identity directory."],
  role_id: ["Role ID", "The role to assign from this directory's role catalog."],
  slug: [
    "Resource namespace",
    "A lowercase namespace that identifies this resource in permission names.",
  ],
  audience: [
    "Audience URL",
    "The resource API audience tokens will identify. Use HTTPS, or HTTP for a loopback development URL.",
  ],
  description: ["Description", "Explain what this scope allows, using up to 1,000 characters."],
  name: ["Name", "A recognizable name for your team."],
  enabled: ["Enabled", "Allow this configuration to be used."],
  token_endpoint_auth_method: [
    "Application credentials",
    "Public apps cannot keep a secret. Server applications authenticate with a client secret.",
  ],
  authorization_code: [
    "Customer sign-in",
    "Allow customers to sign in through the authorization code flow.",
  ],
  client_credentials: [
    "Machine-to-machine access",
    "Allow this application to access APIs without a signed-in customer.",
  ],
  refresh_token: [
    "Refresh tokens",
    "Allow sessions to obtain new access tokens using rotating refresh tokens.",
  ],
  require_pkce: ["Require PKCE", "Required for interactive sign-in. Keep this enabled."],
  require_dpop: ["Require proof of possession", "Bind tokens to a client-held key using DPoP."],
  redirect_uris: [
    "Redirect URLs",
    "Exact URLs where your application receives the sign-in response.",
  ],
  post_logout_redirect_uris: [
    "Sign-out redirect URLs",
    "Approved destinations after a customer signs out.",
  ],
  oidc_scopes: [
    "Identity scopes",
    "Request openid for identity tokens. Add email or profile only when needed.",
  ],
  scope_ids: [
    "Resource scope IDs",
    "Enter resource scope IDs from this directory's scope catalog.",
  ],
  require_organization: [
    "Require organization membership",
    "Require a customer to select an organization they belong to.",
  ],
  signup_policy: [
    "Signup policy",
    "Open signup allows self-registration. Invitation only requires an invitation. Closed disables new customer signup.",
  ],
  allow_agent_delegation: [
    "Connected apps and agent access",
    "Allow customers to connect personal services and explicitly approve bounded agent access. Connecting a service alone grants no agent permission.",
  ],
  allow_organization_creation: [
    "Customer organization creation",
    "Allow customers to create their own organizations.",
  ],
  issuer: ["Issuer URL", "The exact issuer URL supplied by your identity provider."],
  connector_id: [
    "Connected app ID",
    "A connected service configured in this directory. Add more services from the agent’s Connected services page.",
  ],
  scope_id: [
    "Action scope ID",
    "An existing enabled resource scope already allowed for this application.",
  ],
  client_id: ["Client ID", "The application identifier registered with your identity provider."],
  kind: ["Provider type", "Choose the service customers will use to sign in."],
};
/** Human-readable labels preserve the API wire values. */
export function optionLabel(name: string, value: string): string {
  const labels: Record<string, Record<string, string>> = {
    signup_policy: { open: "Open signup", invite_only: "Invitation only", closed: "Closed" },
    kind: { google: "Google", microsoft: "Microsoft", oidc: "OpenID Connect (OIDC)" },
    role: { admin: "Administrator", member: "Member" },
    token_endpoint_auth_method: {
      none: "Public application — no client secret",
      client_secret_basic: "Server application — client secret",
    },
    oidc_scopes: {
      openid: "OpenID — identity token",
      profile: "Profile — basic profile information",
      email: "Email — email address",
    },
  };
  if (labels[name]?.[value]) return labels[name][value];
  if (name === "permissions") {
    const [resource, verb] = value.split(".");
    return `${verb === "read" ? "View" : "Manage"} ${resource.replaceAll("_", " ")}`;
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
  return /update|^update$/.test(action.id) ? "Save changes" : action.label;
}
export function actionDescription(action: Action): string {
  if (action.id === "agent_binding_create" && action.defaults.expected_revision)
    return "Update this service's requested approval period and permissions. Existing customer approval is not expanded; changed registration invalidates stale consent and credential delivery under the previous revision.";
  if (action.id === "agent_binding_create")
    return "Choose a connected service. Its supported action scope is linked automatically; customers must separately approve access.";
  if (action.id === "provider_create")
    return "Step 1: register the provider. Next, add its client secret securely and configure the callback URL before enabling sign-in.";
  if (action.id === "provider_update")
    return "Enable sign-in only after saving the client secret and registering the exact callback URL with your provider.";
  if (action.id === "update_settings")
    return "Control customer signup and whether customers can create their own organizations.";
  if (action.id === "update") return "Change the directory name and customer signup policy.";
  if (/update_member/.test(action.id)) return "Choose this member's role within the organization.";
  if (/invite/.test(action.id)) return "Send an invitation to the recipient's email address.";
  if (/grant/.test(action.id))
    return "Choose deployment ownership or directory-specific administrative permissions.";
  if (/profile|customer_update/.test(action.id))
    return "Update the display name shown on this account.";
  if (/group_update/.test(action.id))
    return "Update the group name and whether it can participate in access assignments.";
  if (/role_update/.test(action.id))
    return "Update this role's name, availability and resource scopes.";
  if (/scope/.test(action.id))
    return "Describe the permission this scope grants and whether it is available.";
  if (/organization.*update/.test(action.id)) return "Update the organization's display name.";
  if (/create/.test(action.id)) return `Enter the details to ${action.label.toLowerCase()}.`;
  return `Review the details below, then choose ${submitLabel(action)}.`;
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
    "General",
    "URLs & redirects",
    "Authentication & token policy",
    "Access & permissions",
  ].filter((section) =>
    op.fields.some(
      (f) =>
        !["expected_revision", "snapshot"].includes(f.name) &&
        (complex ? fieldSection(f.name) : "General") === section,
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
          <h3>Connect your application</h3>
          <p>
            Choose the application type, register exact redirect URLs, then select the allowed flows
            and access policy. Interactive sign-in requires PKCE.
          </p>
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
                (complex ? fieldSection(f.name) : "General") === section,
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
                          ? "Group ID"
                          : "Customer ID"
                        : action.id.startsWith("agent_") && f.name === "client_id"
                          ? "Application ID"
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
                        <option value="">Choose…</option>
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
                        {f.name !== "require_pkce" && <option value="false">No</option>}
                        <option value="true">Yes</option>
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
                        <option value="">Choose…</option>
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
                        ? "Enter the ID of the assignment target in this identity directory."
                        : f.name === "name" && op.id.includes("scope")
                          ? "A short ASCII permission name within this resource namespace."
                          : action.id.startsWith("agent_") && f.name === "client_id"
                            ? "A confidential interactive application with a client secret and an exact registered callback URL."
                            : (fieldCopy[f.name]?.[1] ?? f.description)}
                      {itemOptions(f)?.length
                        ? " Select multiple with Command/Ctrl or Shift and the arrow keys."
                        : fieldType(f) === "array"
                          ? " Enter one value per line."
                          : ""}
                    </FieldDescription>
                    <FieldError
                      id={`${action.id}-${f.name}-error`}
                      errors={field.state.meta.errors.map((e) => ({
                        message: typeof e === "string" ? e : (e as { message?: string })?.message,
                      }))}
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
          <a href={reloadHref}>Reload current data</a>
        </div>
      )}
      <form.Subscribe selector={(s) => s.isSubmitting}>
        {(pending) => (
          <Button type="submit" disabled={pending}>
            {pending ? "Saving…" : submitLabel(action)}
          </Button>
        )}
      </form.Subscribe>
    </form>
  );
}
