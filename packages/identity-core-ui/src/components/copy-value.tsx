import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "./button";

/** Copies only explicitly supplied public metadata or intentionally displayed one-time values. */
export function CopyValue({
  value,
  label,
  multiline = false,
}: {
  value: string;
  label?: string;
  multiline?: boolean;
}) {
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setStatus("copied");
    } catch {
      setStatus("failed");
    }
  };
  if (!label)
    return (
      <button type="button" className="copy-value" aria-label="Copy value" onClick={copy}>
        {status === "copied" ? <Check size={14} /> : <Copy size={14} />}
        <span role="status">
          {status === "copied" ? "Copied" : status === "failed" ? "Select to copy" : "Copy"}
        </span>
      </button>
    );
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
        onClick={copy}
      >
        {status === "copied" ? <Check /> : <Copy />}
      </Button>
      <span role="status" className="text-sm text-muted-foreground">
        {status === "copied" ? "Copied" : status === "failed" ? "Unable to copy" : ""}
      </span>
    </span>
  );
}
