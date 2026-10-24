import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import type { Config } from "../config/config.server";
export function seal(config: Config, purpose: string, value: unknown, seconds: number): string {
  const key = config.keys[0];
  const kid = createHash("sha256").update(key).digest("hex").slice(0, 12);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(`customer-ui:v1:${config.origin}:${purpose}`));
  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + seconds, value })),
    cipher.final(),
  ]);
  return [
    "v1",
    kid,
    iv.toString("base64url"),
    encrypted.toString("base64url"),
    cipher.getAuthTag().toString("base64url"),
  ].join(".");
}
export function unseal<T>(config: Config, purpose: string, token?: string): T | undefined {
  try {
    if (!token || token.length > 3800) return;
    const [version, kid, iv, data, tag, ...rest] = token.split(".");
    if (version !== "v1" || rest.length) return;
    const key = config.keys.find(
      (k) => createHash("sha256").update(k).digest("hex").slice(0, 12) === kid,
    );
    if (!key) return;
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64url"));
    decipher.setAAD(Buffer.from(`customer-ui:v1:${config.origin}:${purpose}`));
    decipher.setAuthTag(Buffer.from(tag, "base64url"));
    const parsed = JSON.parse(
      Buffer.concat([decipher.update(Buffer.from(data, "base64url")), decipher.final()]).toString(),
    );
    if (!Number.isSafeInteger(parsed.exp) || parsed.exp <= Math.floor(Date.now() / 1000)) return;
    return parsed.value as T;
  } catch {
    return;
  }
}
export function cookie(request: Request, name: string): string | undefined {
  const values = (request.headers.get("cookie") ?? "")
    .split(";")
    .map((s) => s.trim())
    .filter((s) => s.startsWith(`${name}=`));
  return values.length === 1 ? values[0].slice(name.length + 1) : undefined;
}
export function setCookie(
  config: Config,
  name: string,
  value: string,
  seconds: number,
  path = "/",
): string {
  if (value.length > 3800) throw new Error("Cookie too large");
  return `${name}=${value}; Path=${path}; HttpOnly; SameSite=Lax; Max-Age=${seconds}${config.origin.startsWith("https:") ? "; Secure" : ""}`;
}
export function sameSecret(a: string, b: string): boolean {
  const left = Buffer.from(a),
    right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}
export const nonce = () => randomBytes(24).toString("base64url");
export function sessionName(directory?: string): string {
  return directory ? `customer_ui_${directory}` : "customer_ui_admin";
}
export interface Session {
  token: string;
  csrf: string;
}
export function session(request: Request, config: Config, directory?: string): Session | undefined {
  return unseal<Session>(config, sessionName(directory), cookie(request, sessionName(directory)));
}

/** Prevents unbounded per-directory cookie growth. Existing contexts are never silently reused. */
export function assertSessionCapacity(request: Request, directory?: string): void {
  if (!directory) return;
  const names = new Set(
    (request.headers.get("cookie") ?? "")
      .split(";")
      .map((pair) => pair.trim().split("=")[0])
      .filter((name) => /^customer_ui_[0-9a-f-]{36}$/.test(name)),
  );
  if (!names.has(sessionName(directory)) && names.size >= 4)
    throw new Error("Sign out of another directory before starting another session");
}
