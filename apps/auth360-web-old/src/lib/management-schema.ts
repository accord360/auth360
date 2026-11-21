import { z } from "zod";
import { realmInput } from "./realm-schema";
export const tenantId = z.string().regex(/^tnt_[A-Za-z0-9_-]+$/);
export const userId = z.string().regex(/^usr_[A-Za-z0-9_-]+$/);
export const tenantGroupId = z.string().regex(/^grp_[A-Za-z0-9_-]+$/);
export const resourceSetId = z.string().regex(/^rst_[A-Za-z0-9_-]+$/);
export const managementRoleId = z.string().regex(/^rol_[A-Za-z0-9_-]+$/);
export const revision = z.number().int().positive().safe();
export const invitationInput = z.object({
  email: z.email().max(320),
  display_name: z.string().trim().max(200),
  membership_role: z.enum(["member", "owner"]),
});
export const managementGroupInput = realmInput.extend({ description: z.string().max(1000) });
export const managementGroupSettings = z.object({
  name: realmInput.shape.name,
  description: z.string().max(1000),
  status: z.enum(["active", "disabled"]),
  expected_revision: revision,
});
export const resourceSelector = z
  .object({
    kind: z.enum(["tenant", "realm", "client", "group"]),
    selector: z.enum(["exact", "all_of_kind"]),
    realm_id: z
      .string()
      .regex(/^rlm_[A-Za-z0-9_-]+$/)
      .optional(),
    client_id: z
      .string()
      .regex(/^cli_[A-Za-z0-9_-]+$/)
      .optional(),
    group_id: tenantGroupId.optional(),
  })
  .superRefine((value, context) => {
    const expected =
      value.selector === "all_of_kind" || value.kind === "tenant"
        ? []
        : value.kind === "realm"
          ? ["realm_id"]
          : value.kind === "client"
            ? ["realm_id", "client_id"]
            : ["group_id"];
    for (const key of ["realm_id", "client_id", "group_id"] as const)
      if (Boolean(value[key]) !== expected.includes(key))
        context.addIssue({
          code: "custom",
          path: [key],
          message: "Select only the identifiers required for this resource selector.",
        });
  });
export const resourceSetInput = z.object({
  name: realmInput.shape.name,
  description: z.string().max(1000),
  resources: z.array(resourceSelector).min(1).max(100),
});
export const managementRoleInput = z.object({
  code: z
    .string()
    .min(2)
    .max(63)
    .regex(/^[a-z][a-z0-9_]*$/),
  name: realmInput.shape.name,
  permissions: z.array(z.string().min(1)).max(100),
});
