import { z } from "zod";
import { realmInput } from "./realm-schema";
export const roleId = z.string().regex(/^rrol_[A-Za-z0-9_-]+$/);
export const roleInput = z.object({
  code: z
    .string()
    .min(2)
    .max(63)
    .regex(/^[a-z][a-z0-9_]*$/),
  name: realmInput.shape.name,
  description: z.string().max(2000),
  scope_ids: z
    .array(z.string().regex(/^scp_[A-Za-z0-9_-]+$/))
    .min(1, "Choose at least one Resource Server scope.")
    .max(100, "Choose no more than 100 scopes.")
    .refine((ids) => new Set(ids).size === ids.length, "Choose distinct scopes."),
});
