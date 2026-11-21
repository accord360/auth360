import { Fragment } from "react";
export interface ConsoleCrumb {
  label: string;
  href?: string;
}
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@auth360/identity-core-ui/components/breadcrumb";

export function ConsoleBreadcrumb({ items }: { items: ConsoleCrumb[] }) {
  return (
    <Breadcrumb className="min-w-0">
      <BreadcrumbList className="justify-start gap-y-1">
        {items.map((item, index) => (
          <Fragment key={`${item.href ?? item.label}:${index}`}>
            {index > 0 && <BreadcrumbSeparator />}
            <BreadcrumbItem className="max-w-48">
              {item.href ? (
                <BreadcrumbLink className="truncate" href={item.href} title={item.label}>
                  {item.label}
                </BreadcrumbLink>
              ) : (
                <BreadcrumbPage className="truncate" title={item.label}>
                  {item.label}
                </BreadcrumbPage>
              )}
            </BreadcrumbItem>
          </Fragment>
        ))}
      </BreadcrumbList>
    </Breadcrumb>
  );
}
