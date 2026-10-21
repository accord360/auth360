import {
  AlertDialog,
  AlertDialogTrigger,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogCancel,
  AlertDialogAction,
} from "./ui/alert-dialog";
import { Button } from "./ui/button";
export function FormFailure({
  message,
  conflict,
  onReload,
}: {
  message: string | null;
  conflict: boolean;
  onReload: () => void;
}) {
  if (!message) return null;
  return (
    <div className="space-y-3">
      <p role="alert" className="text-destructive">
        {message}
      </p>
      {conflict && (
        <>
          <p className="text-sm text-muted-foreground">
            Your entries are preserved. Reload the current values before trying again.
          </p>
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button type="button" variant="outline">
                Reload Current Values
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>Reload current values?</AlertDialogTitle>
                <AlertDialogDescription>
                  This discards your unsaved entries and loads the latest saved version.
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>Keep Editing</AlertDialogCancel>
                <AlertDialogAction onClick={onReload}>Discard and Reload</AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </>
      )}
    </div>
  );
}
