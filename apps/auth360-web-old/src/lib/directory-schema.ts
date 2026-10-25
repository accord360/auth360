import { z } from "zod";
export const directorySearch = z.object({
  q: z.string().trim().max(200).default(""),
  status: z.enum(["all", "active", "disabled"]).default("all"),
  sort: z.enum(["name_asc", "name_desc"]).default("name_asc"),
  cursor: z.string().max(4096).optional(),
});
export type DirectorySearch = z.infer<typeof directorySearch>;

export const namedDirectorySearch = directorySearch.extend({
  status: z.literal("all").default("all"),
});
