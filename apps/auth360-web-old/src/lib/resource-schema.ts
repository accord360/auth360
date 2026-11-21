import { z } from "zod";
import { realmInput } from "./realm-schema";

export const resourceId = z.string().regex(/^res_[A-Za-z0-9_-]+$/);
export const scopeId = z.string().regex(/^scp_[A-Za-z0-9_-]+$/);
export const audienceInput = z.url("Enter an absolute audience URL.");
export const resourceSlug = z
  .string()
  .regex(
    /^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/,
    "Use 1-63 lowercase letters, digits or hyphens; start with a letter and end with a letter or digit.",
  );
export const resourceInput = z.object({
  slug: resourceSlug,
  name: realmInput.shape.name,
  audience: audienceInput,
});
export const scopeName = z
  .string()
  .min(1)
  .max(128)
  .regex(
    /^[A-Za-z0-9][A-Za-z0-9._:-]*$/,
    "Use letters, numbers, dots, underscores, colons, or hyphens.",
  );
export const scopeInput = z.object({ name: scopeName, description: realmInput.shape.name });
export const realmUserInput = z.object({
  display_name: realmInput.shape.name,
  email: z.email().max(320),
});
export const realmUserId = z.string().regex(/^rusr_[A-Za-z0-9_-]+$/);

export const realmUserSettings = z.object({
  display_name: realmUserInput.shape.display_name,
  status: z.enum(["unchanged", "active", "disabled"]),
});
export const realmIdentifierInput = z
  .object({
    kind: z.enum(["email", "username"]),
    value: z.string().trim().min(1).max(320),
  })
  .superRefine((input, context) => {
    if (input.kind === "email" && !z.email().safeParse(input.value).success)
      context.addIssue({
        code: "custom",
        path: ["value"],
        message: "Enter a valid email address.",
      });
  });
export const resourceSettings = resourceInput.omit({ slug: true }).extend({
  status: z.enum(["active", "disabled"]),
  require_dpop: z.boolean(),
});
