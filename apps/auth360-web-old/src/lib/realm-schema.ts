import { z } from "zod";

export const realmInput = z.object({
  name: z
    .string()
    .trim()
    .min(1, "Enter a name.")
    .refine(
      (value) => new TextEncoder().encode(value).length <= 200,
      "Use a shorter name (at most 200 UTF-8 bytes).",
    ),
  slug: z
    .string()
    .min(1, "Enter a Realm slug.")
    .max(63, "Use at most 63 characters.")
    .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/, "Use lowercase letters, numbers, and single hyphens."),
});

export const realmSecurityInput = z.object({
  oidc_enabled: z.boolean(),
  access_token_ttl_seconds: z.number().int().min(60).max(3600),
  refresh_token_ttl_seconds: z.number().int().min(300).max(31_536_000),
  agent_token_ttl_seconds: z.number().int().min(30).max(600),
  authorization_code_ttl_seconds: z.number().int().min(30).max(300),
  refresh_token_rotation: z
    .boolean()
    .refine((value) => value, "Refresh token rotation is required."),
  dpop_policy: z.enum(["optional", "required_for_agents", "required"]),
});
