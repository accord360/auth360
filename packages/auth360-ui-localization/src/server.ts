import { AsyncLocalStorage } from "node:async_hooks";
import {
  currentLocale,
  installLocaleResolver,
  selectLocale,
  supportedLocales,
  type Locale,
} from "./index";
const requestLocale = new AsyncLocalStorage<{ locale: Locale; path: string }>();
installLocaleResolver(
  () => requestLocale.getStore()?.locale ?? "en",
  () => requestLocale.getStore()?.path ?? "/",
);
/** Wrap before native and streaming rendering; asynchronous work retains its own locale. */
export function withLocale<T>(request: Request, work: () => T): T {
  return requestLocale.run(
    { locale: selectLocale(request), path: new URL(request.url).pathname },
    work,
  );
}
/** Non-secret display preference, with exact-origin POST and a closed local return path. */
export async function localePreference(request: Request, base = ""): Promise<Response | null> {
  const url = new URL(request.url);
  if (url.pathname !== `${base}/locale`) return null;
  const origin = request.headers.get("origin");
  // Referrer-Policy: no-referrer makes native browser form origins opaque.
  // Fetch Metadata is browser-controlled and still proves same-origin initiation.
  const sameOrigin =
    origin === url.origin ||
    ((origin === null || origin === "null") &&
      request.headers.get("sec-fetch-site") === "same-origin");
  if (
    request.method !== "POST" ||
    !sameOrigin ||
    request.headers.get("sec-fetch-site") === "cross-site"
  )
    return new Response(null, { status: 403 });
  const body = await request.text();
  if (body.length > 2048) return new Response(null, { status: 413 });
  const fields = new URLSearchParams(body);
  const locale = fields.get("locale");
  const destination = fields.get("return") ?? `${base}/`;
  if (
    !supportedLocales.includes(locale as Locale) ||
    !destination.startsWith(`${base}/`) ||
    destination.startsWith("//") ||
    /[\\\r\n?#]/.test(destination) ||
    new URL(destination, url.origin).origin !== url.origin
  )
    return new Response(null, { status: 400 });
  return new Response(null, {
    status: 303,
    headers: {
      Location: destination,
      "Set-Cookie": `auth360_locale=${locale}; Path=/; Max-Age=31536000; SameSite=Lax${url.protocol === "https:" ? "; Secure" : ""}`,
      "Cache-Control": "no-store",
    },
  });
}
export { currentLocale };
