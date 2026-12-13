import type { ReactNode } from "react";
import { msg } from "@auth360/ui-localization";
import { AppearanceControls as SharedAppearanceControls } from "@auth360/identity-core-ui/components/appearance-controls";
import { ContextSwitcher } from "@auth360/identity-core-ui/components/context-switcher";
import type { Page } from "./models";

export function AppearanceControls({ page, language }: { page: Page; language: ReactNode }) {
  const { mode, palette } = page.appearance ?? { mode: "light", palette: "accord360" };
  const returnTo =
    page.path + (page.query.action ? `?action=${encodeURIComponent(page.query.action)}` : "");
  const hidden = (
    <>
      <input type="hidden" name="_csrf" value={page.csrf} />
      <input type="hidden" name="context" value={page.admin ? "admin" : page.directory} />
      <input type="hidden" name="return_to" value={returnTo} />
    </>
  );
  return (
    <SharedAppearanceControls
      language={language}
      appearance={{ mode, palette }}
      action={page.themePath ?? "/theme"}
      hidden={hidden}
    />
  );
}

export function DirectorySwitcher({ page, adminBase }: { page: Page; adminBase: string }) {
  const options = page.directories.some((d) => d.id === page.directory)
    ? page.directories
    : [
        { id: page.directory ?? "", name: page.directoryName ?? msg("currentDirectory") },
        ...page.directories,
      ];
  return (
    <ContextSwitcher
      label={msg("switchDirectory")}
      value={page.directory ?? ""}
      options={options}
      onChange={(id) => {
        window.location.href = `${adminBase}/identity-directories/${id}`;
      }}
    />
  );
}
