import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from "./select";
import { useId } from "react";
import { Boxes } from "lucide-react";
import { Field, FieldLabel } from "./field";
/** Presentation-only workspace selection; the host validates and performs navigation. */
export function ContextSwitcher({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: { id: string; name: string }[];
  onChange: (id: string) => void;
}) {
  const id = useId();
  return (
    <Field>
      <FieldLabel className="sr-only" htmlFor={id}>
        {label}
      </FieldLabel>
      <div className="directory-select">
        <Boxes size={16} aria-hidden="true" />
        <Select value={value} onValueChange={onChange}>
          <SelectTrigger id={id} aria-label={label} className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {options.map((o) => (
              <SelectItem key={o.id} value={o.id}>
                {o.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
    </Field>
  );
}
