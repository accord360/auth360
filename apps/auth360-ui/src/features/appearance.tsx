import { useLoaderData } from "@tanstack/react-router";
import { AppearanceControls } from "@auth360/identity-core-ui/components/appearance-controls";

export function PlatformAppearance() {
  const appearance = useLoaderData({ from: "__root__" }).appearance;
  return <AppearanceControls appearance={appearance} action="/appearance" />;
}
