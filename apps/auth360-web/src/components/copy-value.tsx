import { useState } from "react";
import { Check, Clipboard } from "lucide-react";
import { Button } from "./ui/button";

export function CopyValue({
  value,
  label,
  multiline = false,
}: {
  value: string;
  label: string;
  multiline?: boolean;
}) {
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");
  return (
    <span className={`inline-flex max-w-full gap-2 ${multiline ? "items-start" : "items-center"}`}>
      <code className={`min-w-0 break-all text-sm ${multiline ? "whitespace-pre-wrap" : ""}`}>
        {value}
      </code>
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        aria-label={`Copy ${label}`}
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value);
            setStatus("copied");
          } catch {
            setStatus("failed");
          }
        }}
      >
        {status === "copied" ? <Check /> : <Clipboard />}
      </Button>
      <span role="status" className="text-sm text-muted-foreground">
        {status === "copied" ? "Copied" : status === "failed" ? "Unable to copy" : ""}
      </span>
    </span>
  );
}
