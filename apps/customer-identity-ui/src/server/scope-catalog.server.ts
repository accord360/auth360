import { msg } from "@auth360/ui-localization";
/** Public metadata assistance only. Provider/customer credentials never enter this module. */
export interface ScopeOption {
  value: string;
  description: string;
}
export interface ScopeCatalog {
  state: "published" | "fallback" | "manual";
  options: ScopeOption[];
  source?: string;
}
const sources: Record<string, string> = {
  google_calendar: "https://www.googleapis.com/discovery/v1/apis/calendar/v3/rest",
  google_gmail: "https://gmail.googleapis.com/$discovery/rest?version=v1",
  salesforce: "https://login.salesforce.com/.well-known/openid-configuration",
};
const bundled: Record<string, string[]> = {
  google_calendar: [
    "openid",
    "email",
    "profile",
    "https://www.googleapis.com/auth/calendar.freebusy",
    "https://www.googleapis.com/auth/calendar.readonly",
  ],
  google_gmail: [
    "openid",
    "email",
    "profile",
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/gmail.send",
  ],
  salesforce: ["openid", "profile", "email", "refresh_token", "api"],
};
export function validScope(value: string) {
  return value.length > 0 && value.length <= 256 && /^[\x21\x23-\x5B\x5D-\x7E]+$/.test(value);
}
function object(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}
export function parsePublishedScopes(kind: string, value: unknown): ScopeOption[] {
  const root = object(value);
  const options: ScopeOption[] =
    kind === "salesforce"
      ? ((Array.isArray(root.scopes_supported)
          ? root.scopes_supported.map((value) => ({ value, description: "" }))
          : []) as ScopeOption[])
      : Object.entries(object(object(object(root.auth).oauth2).scopes)).map(([value, details]) => ({
          value,
          description:
            typeof object(details).description === "string"
              ? String(object(details).description).slice(0, 512)
              : "",
        }));
  if (
    !options.length ||
    options.length > 128 ||
    options.some((option) => typeof option.value !== "string" || !validScope(option.value))
  )
    throw new Error(msg("invalidPublicScopeCatalog"));
  const combined = new Map(
    (bundled[kind] ?? []).map((value) => [value, { value, description: "" }]),
  );
  for (const option of options) combined.set(option.value, option);
  return [...combined.values()].sort((a, b) => a.value.localeCompare(b.value));
}
export function mergeScopeSelection(form: FormData): string[] {
  const selected = form.getAll("scope_choice");
  const manual = form.get("scopes");
  if (
    selected.length > 128 ||
    (manual !== null && typeof manual !== "string") ||
    (typeof manual === "string" && manual.length > 8192)
  )
    throw new Error(msg("invalidScopes"));
  const values = [
    ...selected,
    ...(typeof manual === "string"
      ? manual
          .split(/\r?\n/)
          .map((value) => value.trim())
          .filter(Boolean)
      : []),
  ];
  if (values.some((value) => typeof value !== "string" || !validScope(value)))
    throw new Error(msg("invalidScopes"));
  const result = [...new Set(values as string[])].sort();
  if (!result.length || result.length > 20) throw new Error(msg("invalidScopes"));
  return result;
}
/** Fixed URLs, no redirects, no credentials, bounded lifetime/body and coalesced public cache. */
export function createScopeCatalogLoader(
  fetcher: typeof fetch = (input, init) => globalThis.fetch(input, init),
  now: () => number = Date.now,
) {
  const cache = new Map<string, { until: number; value: Promise<ScopeCatalog> }>();
  return async (kind: string): Promise<ScopeCatalog> => {
    const source = Object.hasOwn(sources, kind) ? sources[kind] : undefined;
    if (!source) return { state: "manual", options: [] };
    const hit = cache.get(kind);
    if (hit && hit.until > now()) return hit.value;
    const value = (async (): Promise<ScopeCatalog> => {
      try {
        const response = await fetcher(source, {
          redirect: "error",
          credentials: "omit",
          headers: { Accept: "application/json" },
          signal: AbortSignal.timeout(2500),
        });
        if (
          !response.ok ||
          !response.headers.get("content-type")?.toLowerCase().includes("application/json")
        )
          throw new Error(msg("metadataUnavailable"));
        if (Number(response.headers.get("content-length") ?? 0) > 524288)
          throw new Error(msg("metadataTooLarge"));
        const reader = response.body?.getReader();
        if (!reader) throw new Error(msg("missingMetadata"));
        const chunks: Uint8Array[] = [];
        let length = 0;
        try {
          while (true) {
            const result = await reader.read();
            if (result.done) break;
            length += result.value.length;
            if (length > 524288) throw new Error(msg("metadataTooLarge"));
            chunks.push(result.value);
          }
        } finally {
          await reader.cancel().catch(() => {});
          reader.releaseLock();
        }
        const body = new Uint8Array(length);
        let offset = 0;
        for (const chunk of chunks) {
          body.set(chunk, offset);
          offset += chunk.length;
        }
        return {
          state: "published",
          options: parsePublishedScopes(
            kind,
            JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body)),
          ),
          source,
        };
      } catch {
        return {
          state: "fallback",
          options: (bundled[kind] ?? []).map((value) => ({ value, description: "" })),
          source,
        };
      }
    })();
    cache.set(kind, { until: now() + 30000, value });
    const result = await value;
    cache.set(kind, {
      until: now() + (result.state === "published" ? 3600000 : 30000),
      value: Promise.resolve(result),
    });
    return result;
  };
}
export const loadScopeCatalog = createScopeCatalogLoader();
