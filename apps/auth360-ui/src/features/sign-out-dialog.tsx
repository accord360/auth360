import { msg } from "@auth360/ui-localization";
import { useState } from "react";
import { LogOut } from "lucide-react";
import { Button } from "@auth360/identity-core-ui/components/button";
import {
  AlertDialog,
  AlertDialogTrigger,
  AlertDialogContent,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogCancel,
} from "@auth360/identity-core-ui/components/alert-dialog";

export function SignOutDialog({ icon = false }: { icon?: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <AlertDialog open={open} onOpenChange={setOpen}>
      <AlertDialogTrigger asChild>
        <Button
          asChild
          variant={icon ? "ghost" : "outline"}
          size={icon ? "icon" : "default"}
          className={icon ? "sidebar-signout" : undefined}
        >
          <a
            href="/auth/logout"
            aria-label={msg("signOut")}
            onClick={(event) => {
              event.preventDefault();
              setOpen(true);
            }}
          >
            {icon ? <LogOut size={17} aria-hidden="true" /> : msg("signOut")}
          </a>
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogTitle>{msg("signOutOfAuth360")}</AlertDialogTitle>
        <AlertDialogDescription>{msg("youLlNeedToSignInAgainTo")}</AlertDialogDescription>
        <AlertDialogFooter>
          <AlertDialogCancel>{msg("cancel")}</AlertDialogCancel>
          <form method="post" action="/auth/logout">
            <Button type="submit" className="w-full">
              {msg("signOut")}
            </Button>
          </form>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
