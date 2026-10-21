import { z } from "zod";
import { realmInput } from "./realm-schema";

export const clientScope = z.object({
  tenantId: z
    .string()
    .regex(/^tnt_[A-Za-z0-9_-]+$/)
    .optional(),
  realmId: z.string().regex(/^rlm_[A-Za-z0-9_-]+$/),
});
export const applicationTypes = {
  native: "Native",
  single_page_web: "Single-Page Web Application",
  regular_web: "Regular Web Application",
  machine_to_machine: "Machine-to-Machine",
} as const;
export const applicationType = z.enum([
  "native",
  "single_page_web",
  "regular_web",
  "machine_to_machine",
]);
export const callbackInput = z
  .string()
  .min(1, "Enter an exact callback URI.")
  .refine((value) => {
    try {
      const url = new URL(value);
      return !url.hash && !url.username && !url.password && !value.includes("*");
    } catch {
      return false;
    }
  }, "Enter an absolute callback URI without wildcards, credentials, or a fragment.");
export const createClientInput = z
  .object({
    name: realmInput.shape.name,
    application_type: applicationType,
    callback_uri: z.string(),
    require_dpop: z.boolean(),
  })
  .superRefine((value, context) => {
    if (value.application_type !== "machine_to_machine") {
      const parsed = callbackInput.safeParse(value.callback_uri);
      if (!parsed.success)
        for (const issue of parsed.error.issues)
          context.addIssue({ code: "custom", path: ["callback_uri"], message: issue.message });
    }
  });
export const updateClientInput = z.object({
  expected_revision: z.number().int().nonnegative(),
  name: realmInput.shape.name,
  application_type: applicationType,
  client_type: z.enum(["public", "confidential"]),
  token_endpoint_auth_method: z.enum(["none", "client_secret_basic", "private_key_jwt"]),
  status: z.enum(["active", "disabled"]),
  grant_types: z
    .array(z.enum(["authorization_code", "refresh_token", "client_credentials"]))
    .min(1),
  require_pkce: z.boolean(),
  require_dpop: z.boolean(),
});
export type ClientScope = z.infer<typeof clientScope>;
export const clientId = z.string().regex(/^cli_[A-Za-z0-9_-]+$/);
export function realmHref(scope: ClientScope) {
  return scope.tenantId
    ? `/tenants/${scope.tenantId}/realms/${scope.realmId}`
    : `/realm/${scope.realmId}`;
}
