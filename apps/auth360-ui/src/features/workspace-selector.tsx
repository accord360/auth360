import { useId } from "react";
import { Field, FieldLabel, FieldDescription } from "@auth360/identity-core-ui";
import type { Workspace } from "../server/platform.server";
export function WorkspaceSelector({
  workspaces,
  currentId,
  currentName,
  incomplete,
}: {
  workspaces: Workspace[];
  currentId?: string;
  currentName: string;
  incomplete: boolean;
}) {
  const id = useId();
  return (
    <div className="m-3 rounded-xl border bg-muted/30 p-3">
      <Field>
        <FieldLabel htmlFor={id}>Workspace</FieldLabel>
        <select
          id={id}
          value={currentId ?? ""}
          aria-describedby={`${id}-help`}
          className="w-full min-w-0 rounded-lg border bg-background px-2 py-2 text-sm focus-visible:outline-2 focus-visible:outline-ring"
          onChange={(event) => {
            const selected = event.target.value;
            if (workspaces.some((workspace) => workspace.id === selected))
              window.location.assign(`/workspaces/${encodeURIComponent(selected)}`);
          }}
        >
          <option value="" disabled>
            Choose a workspace
          </option>
          {currentId && !workspaces.some((workspace) => workspace.id === currentId) && (
            <option value={currentId}>{currentName}</option>
          )}
          {workspaces.map((workspace) => (
            <option key={workspace.id} value={workspace.id}>
              {workspace.name} · {workspace.role.replaceAll("_", " ")}
            </option>
          ))}
        </select>
        <FieldDescription id={`${id}-help`}>
          {incomplete
            ? "More workspaces may be available in the full list."
            : "Switch your workspace context."}
        </FieldDescription>
        <a className="text-xs text-primary underline" href="/workspaces">
          View all workspaces
        </a>
      </Field>
    </div>
  );
}
