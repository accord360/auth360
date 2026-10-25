import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { managementApi, unwrap } from "./api.server";
import { readConfig } from "./config.server";

export const signupInput = z.object({
  email: z.email().max(320),
  display_name: z.string().trim().min(1).max(200),
  tenant_name: z.string().trim().min(1).max(200),
  password: z.string().min(12, "Use at least 12 characters.").max(1024),
});

export const signupEnvironment = createServerFn({ method: "GET" }).handler(() => ({
  local: readConfig().local,
  mode: readConfig().mode,
}));

export const startSignup = createServerFn({ method: "POST" })
  .validator(signupInput)
  .handler(async ({ data }) => {
    try {
      unwrap(await managementApi(readConfig()).POST("/signup/start", { body: data }));
      return { accepted: true, error: null };
    } catch {
      return { accepted: false, error: "Unable to submit your signup. Try again." };
    }
  });

export const resendSignup = createServerFn({ method: "POST" })
  .validator(z.object({ email: z.email().max(320) }))
  .handler(async ({ data }) => {
    try {
      unwrap(await managementApi(readConfig()).POST("/signup/resend", { body: data }));
      return { accepted: true };
    } catch {
      return { accepted: false };
    }
  });
