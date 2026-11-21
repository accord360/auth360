import type { Page } from "@auth360/customer-identity-console";
type Json = Page["data"];
import { publicPath, basePath } from "./base-path";
export function mountPage(page: Page): Page {
  if (!basePath) return page;
  const rows = (value: Json): Json => {
    if (Array.isArray(value)) return value.map(rows);
    if (!value || typeof value !== "object") return value;
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [
        key,
        key === "__href" && typeof item === "string" ? publicPath(item) : rows(item),
      ]),
    );
  };
  return {
    ...page,
    path: publicPath(page.path),
    themePath: publicPath("/theme"),
    data: rows(page.data),
    navigation: page.navigation.map((link) => ({ ...link, href: publicPath(link.href) })),
    overview: page.overview?.map((link) => ({ ...link, href: publicPath(link.href) })),
    protocol: page.protocol && {
      ...page.protocol,
      checks: page.protocol.checks?.map((check) => ({
        ...check,
        href: check.href && publicPath(check.href),
      })),
    },
  };
}
