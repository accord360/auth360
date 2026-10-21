import { createFileRoute, Outlet } from "@tanstack/react-router";
export const Route = createFileRoute("/tenants/$tenantId/resource-sets")({ component: Outlet });
