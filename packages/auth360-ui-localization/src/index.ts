import english from "./en.json";
import hindi from "./hi.json";
export type Locale = "en" | "hi" | "en-XA";
export const supportedLocales: readonly Locale[] = ["en", "hi", "en-XA"];
const catalog: Readonly<Record<string, string>> = english;
export const publicLocales = ["en", "hi"] as const;
const hindiCatalog: Readonly<Record<string, string>> = hindi;
const reverse = new Map(Object.entries(catalog).map(([key, value]) => [value, key]));
let serverPath: () => string = () => "/";
let serverLocale: () => Locale = () => "en";
/** Install a request-local resolver once at server entry; never store a selected request locale here. */
export function installLocaleResolver(resolver: () => Locale, path?: () => string) {
  serverLocale = resolver;
  if (path) serverPath = path;
}
export function currentPath(): string {
  return typeof document === "undefined" ? serverPath() : location.pathname;
}
export function normalizeLocale(value: string | null | undefined): Locale {
  if (value?.toLowerCase() === "en-xa") return "en-XA";
  return /^hi(?:-[a-z0-9]{1,8})*$/i.test(value ?? "") ? "hi" : "en";
}
export function currentLocale(): Locale {
  return typeof document === "undefined"
    ? serverLocale()
    : normalizeLocale(document.documentElement.lang);
}
export function selectLocale(request: Request): Locale {
  const preferences = (request.headers.get("cookie") ?? "")
    .split(";")
    .map((v) => v.trim())
    .filter((v) => v.startsWith("auth360_locale="));
  if (preferences.length === 1)
    return normalizeLocale(preferences[0].slice("auth360_locale=".length));
  const languages = (request.headers.get("accept-language") ?? "")
    .slice(0, 1024)
    .split(",")
    .map((value, index) => {
      const [name, ...parts] = value.trim().split(";");
      const q = parts.find((p) => p.trim().startsWith("q="));
      const weight = q ? Number(q.trim().slice(2)) : 1;
      return {
        name,
        weight: Number.isFinite(weight) && weight > 0 && weight <= 1 ? weight : 0,
        index,
      };
    })
    .sort((a, b) => b.weight - a.weight || a.index - b.index);
  for (const item of languages) {
    if (item.weight === 0) continue;
    if (item.name.toLowerCase() === "en-xa") return "en-XA";
    if (/^hi(?:-|$)/i.test(item.name)) return "hi";
    if (/^en(?:-|$)/i.test(item.name)) return "en";
  }
  return "en";
}
const accents: Record<string, string> = {
  a: "á",
  e: "ë",
  i: "ï",
  o: "ö",
  u: "ü",
  A: "Á",
  E: "Ë",
  I: "Ï",
  O: "Ö",
  U: "Ü",
};
export function pseudolocalize(value: string): string {
  return `⟦${value.replace(/\{[^}]+\}|[A-Za-z]/g, (token) => (token.startsWith("{") ? token : (accents[token] ?? token)))}⟧`;
}
/** Text only. React/HTML renderers remain responsible for normal escaping. */
export function msg(
  key: string,
  values: Record<string, string | number> = {},
  locale: Locale = currentLocale(),
): string {
  const source = catalog[key] ?? "Message unavailable";
  const template =
    locale === "en-XA"
      ? pseudolocalize(source)
      : locale === "hi"
        ? (hindiCatalog[key] ?? source)
        : source;
  return template.replace(/\{([\w]+)\}/g, (_, name: string) => String(values[name] ?? ""));
}
/** Only use for application-owned workflow metadata, never arbitrary user data. */
export function translateKnown(value: string, locale: Locale = currentLocale()): string {
  const key = reverse.get(value);
  return key ? msg(key, {}, locale) : value;
}
export function number(value: number, locale: Locale = currentLocale()) {
  return new Intl.NumberFormat(locale === "en-XA" ? "en" : locale).format(value);
}
export function plural(
  key: string,
  count: number,
  values: Record<string, string | number> = {},
  locale: Locale = currentLocale(),
) {
  const category = new Intl.PluralRules(locale === "en-XA" ? "en" : locale).select(count);
  return msg(
    catalog[`${key}.${category}`] ? `${key}.${category}` : `${key}.other`,
    { ...values, count: number(count, locale) },
    locale,
  );
}
/** Lazy references keep module-level metadata independent of the locale at module import. */
export function messageRef(key: string): string {
  return `@auth360-text:${key}`;
}
export function localized<T extends object>(value: T): T {
  return new Proxy(value, {
    get(target, property, receiver) {
      const item = Reflect.get(target, property, receiver);
      if (typeof item === "string" && item.startsWith("@auth360-text:")) return msg(item.slice(14));
      if (
        item &&
        typeof item === "object" &&
        (Array.isArray(item) || Object.getPrototypeOf(item) === Object.prototype)
      )
        return localized(item);
      return item;
    },
  });
}

/** Humanize trusted field identifiers while leaving user values untouched. */
export function fieldLabel(value: string): string {
  const source = value.replaceAll("_", " ").replaceAll("-", " ");
  const title = source.replace(/\b\w/g, (c) => c.toUpperCase());
  if (reverse.has(title)) return translateKnown(title);
  const sentence = source.charAt(0).toUpperCase() + source.slice(1).toLowerCase();
  return currentLocale() === "en" ? title : translateKnown(sentence);
}
/** Only for internal navigation metadata comparisons, never identity or authority. */
export function sourceText(value: string): string {
  const entry = Object.entries(hindiCatalog).find(([, translation]) => translation === value);
  return entry ? (catalog[entry[0]] ?? value) : value;
}
/** Localize validation at presentation time; schema configuration remains request independent. */
export function validationErrors(errors: readonly unknown[]): { message: string }[] {
  return errors.map((error) => {
    const issue =
      error && typeof error === "object"
        ? (error as {
            code?: string;
            message?: string;
            minimum?: number;
            maximum?: number;
            origin?: string;
            format?: string;
          })
        : null;
    const message = typeof error === "string" ? error : (issue?.message ?? "");
    if (currentLocale() !== "hi") return { message };
    if (reverse.has(message)) return { message: translateKnown(message) };
    if (/^[\s\S]*[\u0900-\u097f]/.test(message)) return { message };
    if (issue?.format === "email") return { message: msg("enterValidEmailAddress") };
    if (issue?.code === "too_small" && issue.origin === "string")
      return { message: msg("validation.minimumCharacters", { minimum: issue.minimum ?? 1 }) };
    if (issue?.code === "too_big" && issue.origin === "string")
      return { message: msg("validation.maximumCharacters", { maximum: issue.maximum ?? 0 }) };
    if (issue?.code === "invalid_value") return { message: msg("validation.chooseOption") };
    return { message: msg("validation.invalidValue") };
  });
}

/** Display trusted application enum values without changing wire values or English casing. */
export function enumLabel(value: string): string {
  return currentLocale() === "en" ? value.replaceAll("_", " ") : fieldLabel(value);
}
