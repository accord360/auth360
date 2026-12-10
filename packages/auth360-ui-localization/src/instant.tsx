import { useEffect, useState } from "react";
import { currentLocale, msg } from "./index";
/** Only offset-bearing instants or explicit epoch seconds qualify; calendar dates never do. */
export function instantDate(value: string | number): Date | null {
  if (
    typeof value === "string" &&
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:\d\d)$/.test(value)
  )
    return null;
  const date = new Date(typeof value === "number" ? value * 1000 : value);
  return Number.isFinite(date.getTime()) ? date : null;
}
export function formatInstant(
  value: string | number,
  timeZone: string,
  locale = currentLocale(),
): string {
  const date = instantDate(value);
  if (!date) return msg("instant.unavailable", {}, locale);
  try {
    return new Intl.DateTimeFormat(locale === "en-XA" ? "en" : locale, {
      dateStyle: "medium",
      timeStyle: "long",
      timeZone,
    }).format(date);
  } catch {
    return msg("instant.unavailable", {}, locale);
  }
}
/** Hydrated UI: neutral initial server/client output, then browser's actual IANA zone. */
export function ViewerInstant({ value }: { value: string | number }) {
  const [zone, setZone] = useState<string | null>(null);
  useEffect(() => {
    setZone(Intl.DateTimeFormat().resolvedOptions().timeZone);
  }, []);
  const date = instantDate(value);
  return date ? (
    <time dateTime={date.toISOString()} data-viewer-instant={date.toISOString()}>
      {zone ? formatInstant(value, zone) : msg("instant.pending")}
    </time>
  ) : (
    <span>{msg("instant.unavailable")}</span>
  );
}
/** Native documents stay non-hydrated; this only formats explicit time elements. */
export function NativeInstant({ value }: { value: string | number }) {
  const date = instantDate(value);
  return date ? (
    <time dateTime={date.toISOString()} data-viewer-instant={date.toISOString()}>
      {msg("instant.pending")}
    </time>
  ) : (
    <span>{msg("instant.unavailable")}</span>
  );
}
export const nativeInstantScript = `(function(){var zone=Intl.DateTimeFormat().resolvedOptions().timeZone;var locale=document.documentElement.lang==='en-XA'?'en':document.documentElement.lang;document.querySelectorAll('time[data-viewer-instant]').forEach(function(el){var date=new Date(el.getAttribute('datetime'));if(Number.isFinite(date.getTime())){el.textContent=new Intl.DateTimeFormat(locale,{dateStyle:'medium',timeStyle:'long',timeZone:zone}).format(date);}});})();`;
