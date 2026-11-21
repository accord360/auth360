import type { ComponentProps } from "react";
import { Eye, EyeOff } from "lucide-react";
import { Input } from "./input";

/** Uncontrolled credential input. Hosts enhance visibility without owning its value. */
export function SecretInput({
  id,
  label,
  ...props
}: Omit<ComponentProps<"input">, "type"> & { id: string; label: string }) {
  return (
    <div className="secret-field" data-secret-field>
      <Input {...props} id={id} type="password" />
      <button
        type="button"
        className="secret-toggle"
        data-secret-toggle
        data-label={label}
        aria-label={`Show ${label.toLowerCase()}`}
        aria-controls={id}
        aria-pressed="false"
        hidden
      >
        <span data-secret-show>
          <Eye size={18} />
        </span>
        <span data-secret-hide hidden>
          <EyeOff size={18} />
        </span>
      </button>
    </div>
  );
}

/** Fixed, value-blind enhancement, authorized by a CSP hash in native documents. */
export const secretVisibilityScript = `(() => {
  const buttons = document.querySelectorAll("[data-secret-toggle]");
  const setVisibility = (button, input, show) => {
    input.type = show ? "text" : "password";
    button.setAttribute("aria-pressed", String(show));
    button.setAttribute("aria-label", (show ? "Hide " : "Show ") + button.dataset.label.toLowerCase());
    button.querySelector("[data-secret-show]").hidden = show;
    button.querySelector("[data-secret-hide]").hidden = !show;
  };
  buttons.forEach(button => {
    const input = button.closest("[data-secret-field]").querySelector("input");
    setVisibility(button, input, false);
    button.hidden = false;
    button.addEventListener("click", () => setVisibility(button, input, input.type === "password"));
  });
  window.addEventListener("pageshow", () => buttons.forEach(button =>
    setVisibility(button, button.closest("[data-secret-field]").querySelector("input"), false)));
})();`;
