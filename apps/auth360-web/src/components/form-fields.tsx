import { useId } from "react";
import { Field, FieldLabel, FieldError, FieldDescription } from "./ui/field";
import { Input } from "./ui/input";
import { Checkbox } from "./ui/checkbox";
import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from "./ui/select";

type Errors = Array<{ message?: string } | undefined>;
type Common = { label: string; errors?: Errors; description?: string };

export function TextField({
  label,
  errors = [],
  description,
  ...props
}: Common & React.ComponentProps<typeof Input>) {
  const generated = useId();
  const id = props.id ?? generated;
  const describedBy =
    [description && `${id}-description`, errors.length > 0 && `${id}-error`]
      .filter(Boolean)
      .join(" ") || undefined;
  return (
    <Field data-invalid={errors.length > 0}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input {...props} id={id} aria-invalid={errors.length > 0} aria-describedby={describedBy} />
      {description && <FieldDescription id={`${id}-description`}>{description}</FieldDescription>}
      <FieldError id={`${id}-error`} errors={errors} />
    </Field>
  );
}
export function ChoiceField({
  label,
  value,
  onChange,
  options,
  errors = [],
}: Common & {
  value: string;
  onChange: (value: string) => void;
  options: ReadonlyArray<readonly [string, string]>;
}) {
  const id = useId();
  return (
    <Field data-invalid={errors.length > 0}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger
          id={id}
          aria-invalid={errors.length > 0}
          aria-describedby={errors.length > 0 ? `${id}-error` : undefined}
        >
          <SelectValue placeholder="Select an option">
            {options.find(([option]) => option === value)?.[1] ?? "Select an option"}
          </SelectValue>
        </SelectTrigger>
        <SelectContent>
          {options.map(([value, title]) => (
            <SelectItem key={value} value={value}>
              {title}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <FieldError id={`${id}-error`} errors={errors} />
    </Field>
  );
}
export function BooleanField({
  label,
  value,
  onChange,
  disabled,
  errors = [],
}: {
  label: string;
  value: boolean;
  onChange: (value: boolean) => void;
  disabled?: boolean;
  errors?: Errors;
}) {
  const id = useId();
  return (
    <Field orientation="horizontal" data-invalid={errors.length > 0}>
      <Checkbox
        id={id}
        disabled={disabled}
        checked={value}
        aria-invalid={errors.length > 0}
        aria-describedby={errors.length > 0 ? `${id}-error` : undefined}
        onCheckedChange={(checked) => onChange(checked === true)}
      />
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <FieldError id={`${id}-error`} errors={errors} />
    </Field>
  );
}
