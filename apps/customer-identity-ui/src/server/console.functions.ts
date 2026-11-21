import { basePath, publicPath } from "../lib/base-path";
import { createServerFn } from "@tanstack/react-start";
import { getRequest, appendResponseHeader } from "@tanstack/react-start/server";
import { redirect } from "@tanstack/react-router";
import { z } from "zod";
import { loadPage, mutate } from "./console.server";
import { ApiError, errorMessage } from "./api/client.server";
import { readConfig } from "./config/config.server";
import { sessionName, setCookie } from "./security/cookies.server";
export const getPage = createServerFn({ method: "GET" })
  .validator(
    z.object({
      path: z.string().max(2048),
      cursor: z.string().max(200).optional(),
      query: z.record(z.string(), z.string().max(200)).optional(),
    }),
  )
  .handler(async ({ data }) => {
    if (basePath && data.path.startsWith(basePath + "/"))
      data.path = data.path.slice(basePath.length);
    try {
      return {
        page: await loadPage(getRequest(), data.path, data.cursor, data.query),
        error: undefined,
      };
    } catch (error) {
      if (error instanceof ApiError) {
        if (error.code === "rotation_required")
          throw redirect({ href: publicPath("/admin/rotate-password") });
        if (error.status === 401) {
          const dir = data.path.match(/^\/identity-directories\/([0-9a-f-]{36})/);
          appendResponseHeader("Set-Cookie", setCookie(readConfig(), sessionName(dir?.[1]), "", 0));
          throw redirect({
            href: publicPath(dir ? `/identity-directories/${dir[1]}/login` : "/admin/login"),
          });
        }
        return { page: undefined, error: errorMessage(error.status, error.code) };
      }
      return { page: undefined, error: errorMessage(503) };
    }
  });
export const submitAction = createServerFn({ method: "POST" })
  .validator(
    z.object({
      id: z.string().max(100),
      params: z.record(z.string(), z.string().max(100)),
      body: z.unknown(),
      csrf: z.string().max(100),
    }),
  )
  .handler(async ({ data }) => {
    try {
      const result = await mutate(getRequest(), data);
      return { ok: true, error: undefined, ...result };
    } catch (error) {
      return {
        ok: false,
        error: errorMessage(
          error instanceof ApiError ? error.status : 400,
          error instanceof ApiError ? error.code : undefined,
        ),
      };
    }
  });
