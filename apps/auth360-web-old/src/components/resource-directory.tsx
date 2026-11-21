import { ArrowRight, Plus } from "lucide-react";
import type { ReactNode } from "react";
import { Link, useRouter } from "@tanstack/react-router";
import { useForm } from "@tanstack/react-form";
import { directorySearch, type DirectorySearch } from "@/lib/directory-schema";
import { TextField, ChoiceField } from "@auth360/identity-core-ui/components/form-fields";
import { Button } from "@auth360/identity-core-ui/components/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@auth360/identity-core-ui/components/table";
import {
  Pagination,
  PaginationContent,
  PaginationItem,
} from "@auth360/identity-core-ui/components/pagination";

export function ResourceDirectory<T extends { id: string; name: string }>({
  title,
  base,
  query,
  items,
  nextCursor,
  columns,
  canCreate,
  createLabel,
  statusFilter = true,
  createPath = "new",
  searchLabel = "Search by Name",
}: {
  title: string;
  base: string;
  query: DirectorySearch;
  items: T[];
  nextCursor: string | null | undefined;
  columns: Array<{ label: string; cell: (item: T) => ReactNode }>;
  canCreate: boolean;
  createLabel: string;
  statusFilter?: boolean;
  createPath?: string;
  searchLabel?: string;
}) {
  const router = useRouter();
  const form = useForm({
    defaultValues: { q: query.q, status: query.status, sort: query.sort },
    validators: { onChange: directorySearch.omit({ cursor: true }).required() },
    onSubmit: async ({ value }) => {
      await router.navigate({ to: base, search: value });
    },
  });
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-3xl font-semibold">{title}</h1>
        {canCreate && (
          <Button asChild>
            <Link to={String(`${base}/${createPath}`)}>
              <Plus className="size-4" />
              {createLabel}
            </Link>
          </Button>
        )}
      </div>
      <form
        className="grid grid-cols-1 items-end gap-3 rounded-xl border bg-card p-4 sm:grid-cols-2 xl:grid-cols-[minmax(12rem,1fr)_repeat(2,minmax(9rem,auto))_auto_auto]"
        onSubmit={(event) => {
          event.preventDefault();
          void form.handleSubmit();
        }}
      >
        <div className="min-w-0 sm:col-span-2 xl:col-span-1">
          <form.Field name="q">
            {(field) => (
              <TextField
                label={searchLabel}
                value={field.state.value}
                onChange={(event) => field.handleChange(event.target.value)}
                onBlur={field.handleBlur}
                errors={field.state.meta.errors}
              />
            )}
          </form.Field>
        </div>
        {statusFilter && (
          <>
            <form.Field name="status">
              {(field) => (
                <ChoiceField
                  label="Status"
                  value={field.state.value}
                  onChange={(value) => field.handleChange(value as DirectorySearch["status"])}
                  options={[
                    ["all", "All Statuses"],
                    ["active", "Active"],
                    ["disabled", "Disabled"],
                  ]}
                />
              )}
            </form.Field>
          </>
        )}
        <form.Field name="sort">
          {(field) => (
            <ChoiceField
              label="Sort"
              value={field.state.value}
              onChange={(value) => field.handleChange(value as DirectorySearch["sort"])}
              options={[
                ["name_asc", "Name A–Z"],
                ["name_desc", "Name Z–A"],
              ]}
            />
          )}
        </form.Field>
        <Button type="submit" variant="secondary">
          Apply Filters
        </Button>
        <Button asChild variant="ghost">
          <Link to={base} search={{ q: "", status: "all", sort: "name_asc" }}>
            Clear Filters
          </Link>
        </Button>
      </form>
      <div className="min-w-0 rounded-xl border bg-card">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              {columns.map((column) => (
                <TableHead key={column.label}>{column.label}</TableHead>
              ))}
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.length ? (
              items.map((item) => (
                <TableRow key={item.id}>
                  <TableCell>
                    <Link
                      className="font-medium underline-offset-4 hover:underline"
                      to={String(`${base}/${encodeURIComponent(item.id)}`)}
                    >
                      {item.name}
                    </Link>
                  </TableCell>
                  {columns.map((column) => (
                    <TableCell key={column.label}>{column.cell(item)}</TableCell>
                  ))}
                  <TableCell className="text-right">
                    <Button asChild variant="outline" size="sm" className="text-foreground">
                      <Link
                        to={String(`${base}/${encodeURIComponent(item.id)}`)}
                        aria-label={`View ${item.name}`}
                      >
                        Details
                        <ArrowRight className="size-4" />
                      </Link>
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            ) : (
              <TableRow>
                <TableCell
                  colSpan={columns.length + 2}
                  className="py-12 text-center text-muted-foreground"
                >
                  {query.q || query.status !== "all"
                    ? "No matching resources. Try clearing the filters."
                    : "No resources yet."}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
      <Pagination aria-label="Directory Pages">
        <PaginationContent>
          {query.cursor && (
            <PaginationItem>
              <Button asChild variant="outline">
                <Link to={base} search={{ ...query, cursor: undefined }}>
                  First Page
                </Link>
              </Button>
            </PaginationItem>
          )}
          {nextCursor && (
            <PaginationItem>
              <Button asChild variant="outline">
                <Link to={base} search={{ ...query, cursor: nextCursor }}>
                  Next Page
                </Link>
              </Button>
            </PaginationItem>
          )}
        </PaginationContent>
      </Pagination>
    </>
  );
}
