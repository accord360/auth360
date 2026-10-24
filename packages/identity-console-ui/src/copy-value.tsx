import { useState } from "react";
import { Check, Copy } from "lucide-react";

/** Copy only explicitly supplied public metadata or intentionally displayed values. */
export function CopyValue({ value }: { value: string }) {
  const [copied, setCopied] = useState(false),
    [failed, setFailed] = useState(false);
  return (
    <button
      className="copy-value"
      aria-label="Copy value"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopied(true);
        } catch {
          setFailed(true);
        }
      }}
    >
      {copied ? <Check size={14} /> : <Copy size={14} />}
      <span>{copied ? "Copied" : failed ? "Select to copy" : "Copy"}</span>
    </button>
  );
}
