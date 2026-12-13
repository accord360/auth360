import type { ReactNode } from "react";
import { LocaleControls } from "@auth360/ui-localization/controls";
import { useLoaderData } from "@tanstack/react-router";
import { AppearanceControls } from "@auth360/identity-core-ui/components/appearance-controls";

export function PlatformAppearance({ accountAction }: { accountAction?: ReactNode }) {
  const appearance = useLoaderData({ from: "__root__" }).appearance;
  return (
    <AppearanceControls
      language={<LocaleControls />}
      accountAction={accountAction}
      appearance={appearance}
      action="/appearance"
    />
  );
}
