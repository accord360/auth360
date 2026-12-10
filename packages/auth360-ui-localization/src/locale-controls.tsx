import { LanguageSwitcher } from "@accord360/ui/language-switcher";
import { currentLocale, currentPath, msg } from "./index";

/** Auth360 owns the preference POST; Accord360 UI owns the reusable control. */
export function LocaleControls({
  action = "/locale",
  returnTo = currentPath(),
}: {
  action?: string;
  returnTo?: string;
}) {
  return (
    <form
      method="post"
      action={action}
      data-locale-auto-submit=""
      onChange={(event) => event.currentTarget.requestSubmit()}
      className="a360-root auth360-locale flex min-w-0 shrink-0 flex-wrap items-center gap-2 text-sm"
    >
      <input type="hidden" name="return" value={returnTo} />
      <LanguageSwitcher
        name="locale"
        label={msg("locale.label")}
        value={currentLocale() === "en-XA" ? "en" : currentLocale()}
        options={[
          { value: "en", label: "English", lang: "en" },
          { value: "hi", label: "हिन्दी", lang: "hi" },
        ]}
        className="h-9 appearance-none rounded-md border border-input bg-background pl-3 pr-9 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
        fallbackLabel={msg("locale.change")}
      />
    </form>
  );
}

/** Value-blind enhancement for native documents; hosts authorize its exact CSP hash. */
export const nativeLocaleScript = `(() => {
  document.querySelectorAll('form[data-locale-auto-submit]').forEach(form => {
    form.querySelector('select[name="locale"]').addEventListener('change', () => form.requestSubmit());
  });
})();`;
