import { z } from "zod";

const environmentSchema = z.object({
  ENVIRONMENT: z.enum(["local", "dev", "qa", "prod"]).default("local"),
  API_URL: z.url().default("http://localhost:3001"),
  AUTH360_UI_ACCESS_MODE: z.enum(["management", "standalone"]).default("management"),
  AUTH360_UI_STANDALONE_REALM_ID: z
    .string()
    .regex(/^rlm_[A-Za-z0-9_-]+$/)
    .optional(),
  AUTH360_UI_SECURE_COOKIES: z.enum(["true", "false"]).default("false"),
  AUTH360_PUBLIC_UI_ORIGIN: z.url().default("http://127.0.0.1:3002"),
});

export function readConfig(env: NodeJS.ProcessEnv = process.env) {
  if (env.NODE_ENV === "production" && !env.ENVIRONMENT) {
    throw new Error("ENVIRONMENT is required for production.");
  }
  const parsed = environmentSchema.safeParse(env);
  if (!parsed.success) throw new Error("Invalid UI runtime configuration.");
  const input = parsed.data;
  const local = input.ENVIRONMENT === "local";
  const api = new URL(input.API_URL);
  const origin = new URL(input.AUTH360_PUBLIC_UI_ORIGIN);
  for (const url of [api, origin]) {
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.hash) {
      throw new Error("UI origins must be trusted HTTP(S) URLs.");
    }
  }
  if (origin.pathname !== "/" || origin.search) throw new Error("UI origin cannot include a path.");
  if (
    !local &&
    (!env.API_URL ||
      !env.AUTH360_PUBLIC_UI_ORIGIN ||
      !env.AUTH360_UI_ACCESS_MODE ||
      input.AUTH360_UI_SECURE_COOKIES !== "true" ||
      origin.protocol !== "https:")
  ) {
    throw new Error(
      "Production UI requires explicit API, origin, mode, and secure cookie configuration.",
    );
  }
  if (input.AUTH360_UI_ACCESS_MODE === "standalone" && !input.AUTH360_UI_STANDALONE_REALM_ID) {
    throw new Error("Standalone UI requires a Realm identifier.");
  }
  return {
    apiUrl: api.toString().replace(/\/$/, ""),
    publicOrigin: origin.origin,
    mode: input.AUTH360_UI_ACCESS_MODE,
    realmId: input.AUTH360_UI_STANDALONE_REALM_ID,
    secureCookies: input.AUTH360_UI_SECURE_COOKIES === "true",
    local,
  };
}

export type WebConfig = ReturnType<typeof readConfig> & { requestId?: string };
