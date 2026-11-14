/** Fixed, hash-authorized browser controller. Its only inputs are public WebAuthn
 * options and its only output is the transient public authenticator response.
 * Grants, passwords, email/recovery proofs and sessions remain server-side. */
export const passkeyController = String.raw`(() => {
  const form = document.querySelector('form[data-passkey-kind]');
  if (!form) return;
  const button = form.querySelector('[data-passkey-start]');
  const status = form.querySelector('[data-passkey-status]');
  const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  const encode = value => {
    let text = ''; for (const byte of new Uint8Array(value)) text += String.fromCharCode(byte);
    return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  };
  if (!window.isSecureContext || !navigator.credentials || !window.PublicKeyCredential) {
    button.disabled = true;
    status.textContent = 'Passkeys require a supported browser and a secure connection. Use another device or contact the service operator.';
    return;
  }
  button.addEventListener('click', async () => {
    button.disabled = true;
    status.textContent = 'Follow your device’s passkey prompt.';
    try {
      const options = JSON.parse(form.dataset.passkeyOptions).publicKey;
      options.challenge = decode(options.challenge);
      if (options.user) options.user.id = decode(options.user.id);
      for (const name of ['allowCredentials', 'excludeCredentials'])
        if (options[name]) options[name] = options[name].map(item => ({...item, id: decode(item.id)}));
      const registration = form.dataset.passkeyKind === 'registration';
      const credential = await navigator.credentials[registration ? 'create' : 'get']({publicKey: options});
      if (!credential || credential.type !== 'public-key') throw new Error();
      const response = credential.response;
      const result = {id: credential.id, rawId: encode(credential.rawId), type: credential.type, response: {clientDataJSON: encode(response.clientDataJSON)}, extensions: credential.getClientExtensionResults()};
      if (registration) {
        result.response.attestationObject = encode(response.attestationObject);
        if (response.getTransports) result.response.transports = response.getTransports();
      } else {
        result.response.authenticatorData = encode(response.authenticatorData);
        result.response.signature = encode(response.signature);
        result.response.userHandle = response.userHandle ? encode(response.userHandle) : null;
      }
      form.querySelector('[name="response"]').value = JSON.stringify(result);
      form.requestSubmit();
    } catch {
      status.textContent = 'The passkey request was canceled or unavailable. Try again, or restart this step if it expired.';
      button.disabled = false;
    }
  });
})();`;
