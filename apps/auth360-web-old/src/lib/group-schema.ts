import { z } from "zod";
import { realmInput } from "./realm-schema";

export const groupId = z.string().regex(/^rgrp_[A-Za-z0-9_-]+$/);
export const groupInput = realmInput.extend({ description: z.string().max(2000) });
export const groupSettings = z.object({
  name: realmInput.shape.name,
  description: z.string().max(2000),
  status: z.enum(["active", "disabled"]),
});
