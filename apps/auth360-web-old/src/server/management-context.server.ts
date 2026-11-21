import { getRequest } from "@tanstack/react-start/server";
import { notFound } from "@tanstack/react-router";
import { readConfig } from "./config.server";
import { sessionHandle } from "./auth.server";
import { managementApi } from "./api.server";
export function managementContext(tenantId: string) {
  const config = readConfig();
  if (config.mode !== "management") throw notFound();
  return { api: managementApi(config, sessionHandle(getRequest())), path: { tenant_id: tenantId } };
}
