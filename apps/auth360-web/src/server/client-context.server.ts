import { getRequest } from "@tanstack/react-start/server";
import { notFound } from "@tanstack/react-router";
import type { ClientScope } from "@/lib/client-schema";
import { readConfig } from "./config.server";
import { sessionHandle } from "./auth.server";
import { ApiFailure } from "./http.server";

export function clientContext(scope: ClientScope) {
  const config = readConfig();
  if (
    config.mode === "management"
      ? !scope.tenantId
      : Boolean(scope.tenantId) || scope.realmId !== config.realmId
  )
    throw notFound();
  return {
    config,
    session: sessionHandle(getRequest()),
    path: { tenant_id: scope.tenantId ?? "", realm_id: scope.realmId },
  };
}
export function clientError(error: unknown) {
  return error instanceof ApiFailure ? error.message : "Unable to complete this action. Try again.";
}
