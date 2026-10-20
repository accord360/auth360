import { createFileRoute, Outlet } from "@tanstack/react-router";
export const Route = createFileRoute("/realm/$realmId/roles")({ component: Outlet });
