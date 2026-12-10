/** Value-blind native enhancement. No credential state is hydrated or serialized. */
export const signInPreferencesScript = `(() => {
  document.querySelectorAll('form[data-required-message]').forEach(form => {
    form.querySelectorAll('input[required]').forEach(input => {
      const error = document.getElementById(input.id + '-required-error');
      const update = () => {
        input.setCustomValidity('');
        if (input.validity.valueMissing) input.setCustomValidity(form.dataset.requiredMessage);
      };
      update();
      input.addEventListener('invalid', () => {
        update();
        if (input.validity.valueMissing) {
          input.setAttribute('aria-invalid', 'true');
          error.hidden = false;
        }
      });
      input.addEventListener('input', () => {
        update();
        input.removeAttribute('aria-invalid');
        error.hidden = true;
      });
      window.addEventListener('pageshow', update);
    });
  });
})();`;
