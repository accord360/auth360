/** Vite's non-secret public path is materialized once at container startup. */
export const basePath = import.meta.env.BASE_URL.replace(/\/$/, "");
export function publicPath(path: string): string {
  return path.startsWith("/") &&
    !path.startsWith("//") &&
    !(basePath && (path === basePath || path.startsWith(basePath + "/")))
    ? basePath + path
    : path;
}
