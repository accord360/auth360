import { msg, enumLabel } from "@auth360/ui-localization";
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
        <FieldLabel htmlFor={id}>{msg("workspace")}</FieldLabel>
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
            {msg("chooseWorkspace")}
          </option>
          {currentId && !workspaces.some((workspace) => workspace.id === currentId) && (
            <option value={currentId}>{currentName}</option>
          )}
          {workspaces.map((workspace) => (
            <option key={workspace.id} value={workspace.id}>
              {workspace.name} · {enumLabel(workspace.role)}
            </option>
          ))}
        </select>
        <FieldDescription id={`${id}-help`}>
          {incomplete
            ? msg("moreWorkspacesMayBeAvailableInFullList")
            : msg("switchYourWorkspaceContext")}
        </FieldDescription>
        <a className="text-xs text-primary underline" href="/workspaces">
          {msg("viewAllWorkspaces")}
        </a>
      </Field>
    </div>
  );
}
