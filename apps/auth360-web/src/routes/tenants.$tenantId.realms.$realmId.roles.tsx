import { createFileRoute, Outlet } from "@tanstack/react-router";
export const Route = createFileRoute("/tenants/$tenantId/realms/$realmId/roles")({
  component: Outlet,
});
