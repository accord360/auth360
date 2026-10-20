import { z } from "zod";
import { realmInput } from "./realm-schema";
export const roleId = z.string().regex(/^rrol_[A-Za-z0-9_-]+$/);
export const permissionCode = z
  .string()
  .max(128)
  .regex(/^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$/, "Use an application permission such as orders:read.");
export const permissionInput = z.object({
  code: permissionCode,
  description: z.string().max(2000),
});
export const roleInput = z.object({
  code: z
    .string()
    .min(2)
    .max(63)
    .regex(/^[a-z][a-z0-9_]*$/),
  name: realmInput.shape.name,
  description: z.string().max(2000),
  permissions: z.array(permissionCode).max(100),
});
