import { useUIStrings } from "../lib/ui-text";
import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "./button";

/** Copies only explicitly supplied public metadata or intentionally displayed one-time values. */
export function CopyValue({
  value,
  label,
  multiline = false,
  native = false,
}: {
  value: string;
  label?: string;
  multiline?: boolean;
  /** Selectable server-only presentation for sensitive pages without hydration. */
  native?: boolean;
}) {
  const ui = useUIStrings();
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setStatus("copied");
    } catch {
      setStatus("failed");
    }
  };
  if (native && multiline)
    return (
      <textarea
        aria-label={label ?? ui("Value to copy")}
        readOnly
        value={value}
        rows={Math.min(12, value.split("\n").length)}
        className="w-full rounded-md border bg-background px-3 py-2 font-mono text-sm"
      />
    );
  if (native)
    return (
      <input
        aria-label={label ?? ui("Value to copy")}
        readOnly
        value={value}
        className="w-full rounded-md border bg-background px-3 py-2 font-mono text-sm"
      />
    );
  if (!label)
    return (
      <button type="button" className="copy-value" aria-label={ui("Copy value")} onClick={copy}>
        {status === "copied" ? <Check size={14} /> : <Copy size={14} />}
        <span role="status">
          {status === "copied"
            ? ui("Copied")
            : status === "failed"
              ? ui("Select to copy")
              : ui("Copy")}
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
        {status === "copied" ? ui("Copied") : status === "failed" ? ui("Unable to copy") : ""}
      </span>
    </span>
  );
}
