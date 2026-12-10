import { msg } from "@auth360/ui-localization";
import { z } from "zod";
import { catalog } from "./catalog.generated";
export interface FieldSpec {
  name: string;
  label: string;
  description: string;
  type: string | readonly string[];
  format: string | null;
  options: readonly string[] | null;
  required: boolean;
  items: unknown;
  secret: boolean;
}
export interface Operation {
  id: string;
  path: string;
  method: string;
  params: readonly string[];
  query: readonly string[];
  fields: readonly FieldSpec[];
  native: boolean;
}
export const operations: readonly Operation[] = catalog;
export const uuid = z.string().uuid();
export function operation(id: string): Operation {
  const op = operations.find((v) => v.id === id);
  if (!op) throw new Error(msg("unknownOperation"));
  return op;
}
export function fieldType(field: FieldSpec): string {
  return typeof field.type === "string"
    ? field.type
    : (field.type.find((v) => v !== "null") ?? "string");
}
export function bodySchema(op: Operation) {
  const fields: Record<string, z.ZodType> = {};
  for (const field of op.fields) {
    let schema: z.ZodType;
    const type = fieldType(field);
    if (type === "boolean") schema = field.name === "require_pkce" ? z.literal(true) : z.boolean();
    else if (type === "integer") schema = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
    else if (type === "array") {
      const options = (field.items as { enum?: string[] } | null)?.enum;
      schema = z
        .array(options?.length ? z.enum(options as [string, ...string[]]) : z.string().max(2048))
        .max(100);
    } else schema = field.format === "uuid" ? uuid : z.string().max(field.secret ? 4096 : 4096);
    if (field.options?.length) schema = z.enum(field.options as [string, ...string[]]);
    if (!field.required)
      schema = z.preprocess((v) => (v === "" ? undefined : v), schema.optional().nullable());
    fields[field.name] = schema;
  }
  return z.object(fields).strict();
}
export function parseForm(op: Operation, form: FormData): Record<string, unknown> {
  const value: Record<string, unknown> = {};
  for (const field of op.fields) {
    const raw = form.get(field.name);
    if (raw instanceof File) throw new Error(msg("invalidField"));
    if ((raw === null || raw === "") && !field.required) continue;
    const type = fieldType(field);
    value[field.name] =
      type === "boolean"
        ? raw === "true"
        : type === "integer"
          ? Number(raw)
          : type === "array"
            ? String(raw ?? "")
                .split(/\r?\n/)
                .map((v) => v.trim())
                .filter(Boolean)
            : String(raw ?? "");
  }
  return bodySchema(op).parse(value);
}
export function displayName(value: string): string {
  return value
    .replaceAll("_", " ")
    .replaceAll("-", " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}
export function uiPath(path: string): string {
  return path.replace(/^\/v1/, "").replace(/\/me(?=\/|$)/, "/account");
}
export function fillPath(template: string, params: Record<string, string>): string {
  return template.replace(/\{([^}]+)\}/g, (_, key) => encodeURIComponent(uuid.parse(params[key])));
}
export function matchPath(template: string, path: string): Record<string, string> | undefined {
  const names = [...template.matchAll(/\{([^}]+)\}/g)].map((v) => v[1]);
  const pattern = "^" + template.replace(/\{[^}]+\}/g, "([0-9a-fA-F-]{36})") + "$";
  const match = path.match(new RegExp(pattern));
  if (!match) return;
  const values = match.slice(1);
  if (values.some((v) => !uuid.safeParse(v).success)) return;
  return Object.fromEntries(names.map((name, i) => [name, values[i]]));
}

/** Native forms accept text only, never uploaded files or duplicate scalar values. */
export function formText(form: FormData, name: string): string {
  const values = form.getAll(name);
  if (values.length > 1 || values.some((v) => typeof v !== "string"))
    throw new Error(msg("invalidField"));
  return (values[0] as string | undefined) ?? "";
}
