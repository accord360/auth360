import { readFileSync } from "node:fs";
export interface Config {
  apiUrl: string;
  basePath?: string;
  origin: string;
  local: boolean;
  keys: Buffer[];
  localMailboxUrl?: string;
  platformAuthentication?: boolean;
}
function secret(env: NodeJS.ProcessEnv, name: string): string {
  if (env[name] && env[`${name}_FILE`])
    throw new Error(`Conflicting configuration sources: ${name}`);
  return env[`${name}_FILE`]
    ? readFileSync(env[`${name}_FILE`]!, "utf8").trim()
    : (env[name] ?? "");
}
export function readConfig(env: NodeJS.ProcessEnv = process.env): Config {
  if (
    env.CUSTOMER_UI_PLATFORM_AUTHENTICATION &&
    !["true", "false"].includes(env.CUSTOMER_UI_PLATFORM_AUTHENTICATION)
  )
    throw new Error("Invalid platform authentication presentation setting");
  const local = env.CUSTOMER_UI_ENVIRONMENT === "local";
  if (
    env.CUSTOMER_UI_TELEMETRY_ENABLED &&
    !["true", "false"].includes(env.CUSTOMER_UI_TELEMETRY_ENABLED)
  )
    throw new Error("Invalid UI telemetry setting");
  if (env.CUSTOMER_UI_TELEMETRY_ENABLED === "true") {
    const endpoint = new URL(env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT ?? "");
    if (
      !["http:", "https:"].includes(endpoint.protocol) ||
      endpoint.username ||
      endpoint.password ||
      endpoint.search ||
      endpoint.hash ||
      !endpoint.pathname.endsWith("/v1/traces")
    )
      throw new Error("Invalid UI telemetry endpoint");
  }

  function origin(name: string, internal = false) {
    const value = env[name];
    if (!value) throw new Error(`Missing field: ${name}`);
    const url = new URL(value);
    if (
      url.username ||
      url.password ||
      url.search ||
      url.hash ||
      url.pathname !== "/" ||
      !["http:", "https:"].includes(url.protocol) ||
      (!internal &&
        url.protocol !== "https:" &&
        !(local && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)))
    )
      throw new Error(`Invalid field value: ${name}`);
    return url.origin;
  }
  const keys = secret(env, "CUSTOMER_UI_SESSION_KEYS")
    .split(",")
    .map((key) => {
      if (!/^[A-Za-z0-9_-]{43}$/.test(key)) throw new Error("Invalid UI session keyring");
      const bytes = Buffer.from(key, "base64url");
      if (bytes.length !== 32 || bytes.toString("base64url") !== key)
        throw new Error("Invalid UI session keyring");
      return bytes;
    });
  if (keys.length > 3 || new Set(keys.map((k) => k.toString("hex"))).size !== keys.length)
    throw new Error("Invalid UI session keyring");
  let localMailboxUrl: string | undefined;
  if (env.CUSTOMER_UI_LOCAL_MAILBOX_URL) {
    const mailbox = new URL(env.CUSTOMER_UI_LOCAL_MAILBOX_URL);
    if (
      !local ||
      mailbox.protocol !== "http:" ||
      !["localhost", "127.0.0.1", "[::1]"].includes(mailbox.hostname) ||
      mailbox.username ||
      mailbox.password ||
      mailbox.pathname !== "/" ||
      mailbox.search ||
      mailbox.hash
    )
      throw new Error("Invalid local mailbox URL");
    localMailboxUrl = mailbox.origin;
  }
  const basePath = env.CUSTOMER_UI_BASE_PATH ?? "";
  if (
    basePath &&
    !/^\/customer-identity\/(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|platform-auth)$/.test(
      basePath,
    )
  )
    throw new Error("Invalid UI base path");
  return {
    platformAuthentication: env.CUSTOMER_UI_PLATFORM_AUTHENTICATION === "true",
    basePath,
    localMailboxUrl,
    apiUrl: origin("API_URL", true),
    origin: origin("CUSTOMER_UI_PUBLIC_ORIGIN"),
    local,
    keys,
  };
}
