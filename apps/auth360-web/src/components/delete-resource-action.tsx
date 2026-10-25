import { Link, useRouter } from "@tanstack/react-router";
import { toast } from "sonner";
import { useState } from "react";
import { Trash2 } from "lucide-react";
import { Button } from "@auth360/identity-core-ui/components/button";
import {
  AlertDialog,
  AlertDialogTrigger,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogCancel,
} from "@auth360/identity-core-ui/components/alert-dialog";

export function DeleteResourceAction({
  kind,
  name,
  description,
  onDelete,
  returnTo,
}: {
  kind: string;
  name: string;
  description: string;
  onDelete: () => Promise<{ error: string | null }>;
  returnTo: string;
}) {
  const router = useRouter();
  const realmBase = returnTo.slice(0, returnTo.lastIndexOf("/"));
  const dependencyPages =
    kind === "User"
      ? ["groups", "roles", "clients"]
      : kind === "Group"
        ? ["roles", "clients"]
        : kind === "Role"
          ? ["users", "groups"]
          : [kind === "Client" ? "clients" : "resources"];
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <section className="mt-8 flex flex-wrap items-center justify-between gap-4 rounded-lg border border-destructive/30 p-5">
      <div>
        <h2 className="font-semibold">Delete {kind.toLowerCase()}</h2>
        <p className="mt-1 text-sm text-muted-foreground">{description}</p>
      </div>
      <AlertDialog
        open={open}
        onOpenChange={(value) => {
          if (!pending) {
            setOpen(value);
            setError(null);
          }
        }}
      >
        <AlertDialogTrigger asChild>
          <Button variant="destructive">
            <Trash2 aria-hidden="true" />
            Delete {kind}
          </Button>
        </AlertDialogTrigger>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete {name}?</AlertDialogTitle>
            <AlertDialogDescription>
              {description} This action cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {error && (
            <div className="space-y-2">
              <p role="alert" className="text-sm text-destructive">
                {error}
              </p>
              <nav
                aria-label="Resolve deletion dependencies"
                className="flex flex-wrap gap-3 text-sm"
              >
                {dependencyPages.map((page) => (
                  <Link key={page} to={String(`${realmBase}/${page}`)} className="underline">
                    Manage {page}
                  </Link>
                ))}
              </nav>
            </div>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={pending}>Cancel</AlertDialogCancel>
            <Button
              variant="destructive"
              disabled={pending}
              onClick={async () => {
                setPending(true);
                setError(null);
                try {
                  const result = await onDelete();
                  if (result.error) setError(result.error);
                  else {
                    await router.navigate({ to: returnTo });
                    await router.invalidate();
                    toast.success(`${kind} deleted.`);
                    setOpen(false);
                  }
                } catch {
                  setError("Unable to delete this resource. Try again.");
                } finally {
                  setPending(false);
                }
              }}
            >
              {pending ? "Deleting…" : "Confirm deletion"}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}
