import { getCookie, setCookie } from "@tanstack/react-start/server";
import { z } from "zod";
import { readConfig } from "./config.server";
const cookieName = "auth360-console-context";
const contextSchema = z.object({
  userId: z.string().max(128),
  realms: z
    .record(z.string().regex(/^tnt_[A-Za-z0-9_-]+$/), z.string().regex(/^rlm_[A-Za-z0-9_-]+$/))
    .refine((value) => Object.keys(value).length <= 16),
});
function preferences(userId: string) {
  try {
    const raw = getCookie(cookieName);
    if (!raw || raw.length > 3500) return {};
    const parsed = contextSchema.safeParse(JSON.parse(raw));
    return parsed.success && parsed.data.userId === userId ? parsed.data.realms : {};
  } catch {
    return {};
  }
}
export function preferredRealm(userId: string, tenantId: string) {
  return preferences(userId)[tenantId];
}
/** Called only after the API authorizes the Realm read. This cookie grants no authority. */
export function rememberRealmContext(userId: string, tenantId: string, realmId: string) {
  const previous = preferences(userId);
  const entries = Object.entries(previous)
    .filter(([tenant]) => tenant !== tenantId)
    .slice(-15);
  const value = JSON.stringify({
    userId,
    realms: { ...Object.fromEntries(entries), [tenantId]: realmId },
  });
  setCookie(cookieName, value, {
    path: "/",
    httpOnly: true,
    secure: readConfig().secureCookies,
    sameSite: "lax",
    maxAge: 60 * 60 * 24 * 30,
  });
}
