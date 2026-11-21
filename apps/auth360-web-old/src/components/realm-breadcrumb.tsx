import { Fragment } from "react";
import type { ConsoleData } from "./console-shell";
import { realmHref } from "@/lib/client-schema";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@auth360/identity-core-ui/components/breadcrumb";

export function RealmBreadcrumb({
  console: data,
  tenantId,
  realm,
  current,
}: {
  console: ConsoleData;
  tenantId?: string;
  realm: { id: string; name: string };
  current: string;
}) {
  const tenant = data.tenants.find((item) => item.tenant_id === tenantId);
  const ancestors = [
    ...(data.mode === "management" && tenantId
      ? [
          { label: "Tenants", href: "/tenants" },
          { label: tenant?.name ?? "Tenant", href: `/tenants/${tenantId}` },
        ]
      : []),
    { label: realm.name, href: realmHref({ tenantId, realmId: realm.id }) },
  ];
  return (
    <Breadcrumb>
      <BreadcrumbList>
        {ancestors.map((item) => (
          <Fragment key={item.href}>
            <BreadcrumbItem>
              <BreadcrumbLink href={item.href}>{item.label}</BreadcrumbLink>
            </BreadcrumbItem>
            <BreadcrumbSeparator />
          </Fragment>
        ))}
        <BreadcrumbItem>
          <BreadcrumbPage>{current}</BreadcrumbPage>
        </BreadcrumbItem>
      </BreadcrumbList>
    </Breadcrumb>
  );
}
