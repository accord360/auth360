import { HeaderActions } from "@accord360/ui";
import type { ReactNode } from "react";
import { ChevronDown, Monitor, Palette } from "lucide-react";
import { msg, translateKnown } from "@auth360/ui-localization";
import { palettes } from "@auth360/identity-core-ui/lib/theme";
import { publicPath } from "../../lib/base-path";

export function NativeAppearance({ language }: { language: ReactNode }) {
  return (
    <HeaderActions
      language={language}
      data-native-appearance={publicPath("/appearance")}
      appearance={
        <details>
          <summary className="appearance-trigger a360-theme-trigger">
            <Palette aria-hidden="true" />
            {msg("appearance")}
            <ChevronDown aria-hidden="true" />
          </summary>
          <div className="native-theme-panel">
            <button type="button" role="switch" aria-checked="false">
              {msg("darkMode")}
              <span className="theme-switch" aria-hidden="true">
                <span />
              </span>
            </button>
            <label>
              {msg("accent")}
              <select>
                {palettes.map((value) => (
                  <option key={value} value={value}>
                    {translateKnown(value[0].toUpperCase() + value.slice(1))}
                  </option>
                ))}
              </select>
            </label>
          </div>
        </details>
      }
      system={
        <button
          type="button"
          className="system-trigger"
          aria-pressed="false"
          aria-label={msg("useSystemAppearance")}
          title={msg("useSystemAppearance")}
        >
          <Monitor size={16} aria-hidden="true" />
        </button>
      }
    />
  );
}

// Only read presentation controls. Never serialize or submit the credential form.
export const nativeAppearanceScript = `(() => {
  const group = document.querySelector('[data-native-appearance]');
  const state = document.documentElement.dataset;
  const media = matchMedia('(prefers-color-scheme: dark)');
  const panel = group.querySelector('details');
  const toggle = group.querySelector('[role="switch"]');
  const system = group.querySelector('.system-trigger');
  const select = panel.querySelector('select');
  function sync() {
    const dark = state.theme === 'dark' || (state.theme === 'system' && media.matches);
    toggle.setAttribute('aria-checked', String(dark));
    system.setAttribute('aria-pressed', String(state.theme === 'system'));
    select.value = state.palette;
  }
  async function save(mode, palette) {
    if (select.disabled) return;
    select.disabled = toggle.disabled = system.disabled = true;
    try {
      const result = await fetch(group.dataset.nativeAppearance, {
        method: 'POST', mode: 'same-origin', redirect: 'error',
        headers: {'X-Appearance': 'inline'}, body: new URLSearchParams({mode, palette})
      });
      if (result.status !== 204) return;
      Object.assign(state, {theme: mode, palette});
      const icon = document.querySelector('link[rel="icon"]');
      icon.href = new URL(mode === 'light' ? 'favicon.svg' : 'favicon-' + mode + '.svg', icon.href).href;
    } catch {
      // Keep the last persisted preference.
    } finally {
      sync();
      select.disabled = toggle.disabled = system.disabled = false;
    }
  }
  toggle.onclick = () => save(toggle.getAttribute('aria-checked') === 'true' ? 'light' : 'dark', state.palette);
  system.onclick = () => save('system', state.palette);
  select.onchange = () => save(state.theme, select.value);
  group.onkeydown = event => {
    if (event.key === 'Escape' && panel.open) {
      panel.open = false;
      panel.querySelector('summary').focus();
    }
  };
  document.addEventListener('click', event => { if (!panel.contains(event.target)) panel.open = false; });
  media.addEventListener('change', sync);
  sync();
  group.setAttribute("data-enhanced", "");
})();`;
