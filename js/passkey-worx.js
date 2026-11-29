/*!
 * passkey-worx browser client. No dependencies, no inline script needed, so it
 * runs under a strict Content-Security-Policy. Wire it up with data attributes:
 *
 *   Sign in (any page):
 *     <button type="button"
 *             data-passkey-signin
 *             data-options-url="/passkeys/signin/options"
 *             data-verify-url="/passkeys/signin/verify"
 *             data-status="#passkey-status">Sign in with a passkey</button>
 *   If the page also has <input autocomplete="username webauthn">, browsers that
 *   support it offer saved passkeys right in that field's autofill list.
 *
 *   Add a passkey (signed-in account page):
 *     <input id="passkey-name" maxlength="60">
 *     <button type="button"
 *             data-passkey-register
 *             data-options-url="/account/passkeys/options"
 *             data-verify-url="/account/passkeys/verify"
 *             data-name-input="#passkey-name"
 *             data-status="#passkey-status">Add a passkey</button>
 *
 *   CSRF (optional): put data-csrf-header="X-CSRF-TOKEN" and data-csrf-value="..."
 *   on the button or any ancestor. If a JSON reply carries a "csrf" string, the
 *   value is refreshed, for frameworks that rotate the token on every request.
 *   Add data-csrf-field="csrf_field_name" to also refresh <input name="..."> fields
 *   elsewhere on the page, so a password form still submits after a passkey request.
 *
 * Server replies are JSON. Success: {"ok":true,"redirect":"/somewhere"} (no
 * redirect reloads the page). Failure: {"ok":false,"error":"Message to show"}.
 */
(function () {
  'use strict';

  const supported = typeof window.PublicKeyCredential === 'function' && !!navigator.credentials;

  // --- base64url <-> ArrayBuffer -----------------------------------------

  function toBuffer(b64url) {
    const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64 + '==='.slice((b64.length + 3) % 4));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function toB64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function creationOptions(json) {
    if (typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function') {
      return PublicKeyCredential.parseCreationOptionsFromJSON(json);
    }
    const o = Object.assign({}, json);
    o.challenge = toBuffer(json.challenge);
    o.user = Object.assign({}, json.user, { id: toBuffer(json.user.id) });
    o.excludeCredentials = (json.excludeCredentials || []).map(function (c) {
      return Object.assign({}, c, { id: toBuffer(c.id) });
    });
    return o;
  }

  function requestOptions(json) {
    if (typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function') {
      return PublicKeyCredential.parseRequestOptionsFromJSON(json);
    }
    const o = Object.assign({}, json);
    o.challenge = toBuffer(json.challenge);
    o.allowCredentials = (json.allowCredentials || []).map(function (c) {
      return Object.assign({}, c, { id: toBuffer(c.id) });
    });
    return o;
  }

  function credentialJson(cred) {
    if (typeof cred.toJSON === 'function') {
      try {
        return cred.toJSON();
      } catch (e) {
        // Some browsers ship toJSON() but throw for certain credentials; fall through.
      }
    }
    const r = cred.response;
    const out = {
      id: cred.id,
      rawId: toB64url(cred.rawId),
      type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || null,
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
      response: { clientDataJSON: toB64url(r.clientDataJSON) }
    };
    if (r.attestationObject) {
      out.response.attestationObject = toB64url(r.attestationObject);
      out.response.transports = typeof r.getTransports === 'function' ? r.getTransports() : [];
    } else {
      out.response.authenticatorData = toB64url(r.authenticatorData);
      out.response.signature = toB64url(r.signature);
      out.response.userHandle = r.userHandle ? toB64url(r.userHandle) : null;
    }
    return out;
  }

  // --- talking to the server ---------------------------------------------

  function csrfHolder(el) {
    return el.closest('[data-csrf-header]');
  }

  function post(el, url, body) {
    const headers = { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' };
    const holder = csrfHolder(el);
    if (holder) {
      headers[holder.getAttribute('data-csrf-header')] = holder.getAttribute('data-csrf-value') || '';
    }
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: headers,
      body: JSON.stringify(body || {})
    }).then(function (res) {
      return res.json().catch(function () {
        return { ok: false, error: 'The server sent an unexpected reply (' + res.status + ').' };
      });
    }).then(function (data) {
      if (holder && typeof data.csrf === 'string') {
        holder.setAttribute('data-csrf-value', data.csrf);
        // Keep ordinary forms on the page (e.g. the password form) in step too.
        const field = holder.getAttribute('data-csrf-field');
        if (field) {
          document.querySelectorAll('input[name="' + field.replace(/"/g, '') + '"]').forEach(function (input) {
            input.value = data.csrf;
          });
        }
      }
      if (!data.ok) {
        throw new Error(data.error || 'Something went wrong. Try again.');
      }
      return data;
    });
  }

  function statusFor(el) {
    const sel = el.getAttribute('data-status');
    return sel ? document.querySelector(sel) : null;
  }

  function say(el, text, isError) {
    const box = statusFor(el);
    if (!box) {
      return;
    }
    box.textContent = text;
    box.classList.toggle('is-error', !!isError);
  }

  function friendly(err) {
    if (err && (err.name === 'NotAllowedError' || err.name === 'AbortError')) {
      return 'Passkey request cancelled or timed out.';
    }
    if (err && err.name === 'InvalidStateError') {
      return 'This device already has a passkey for your account.';
    }
    if (err && err.name === 'SecurityError') {
      return 'Passkeys are not available on this address.';
    }
    return (err && err.message) || 'Something went wrong. Try again.';
  }

  function finish(data) {
    if (data.redirect) {
      window.location.assign(data.redirect);
    } else {
      window.location.reload();
    }
  }

  // --- sign in -------------------------------------------------------------

  let conditional = null; // AbortController for a pending autofill request

  function signIn(btn, mediation) {
    const optionsUrl = btn.getAttribute('data-options-url');
    const verifyUrl = btn.getAttribute('data-verify-url');

    if (conditional) {
      conditional.abort();
      conditional = null;
    }

    return post(btn, optionsUrl).then(function (data) {
      const req = { publicKey: requestOptions(data.options) };
      if (mediation === 'conditional') {
        conditional = new AbortController();
        req.mediation = 'conditional';
        req.signal = conditional.signal;
      }
      return navigator.credentials.get(req);
    }).then(function (cred) {
      conditional = null;
      say(btn, 'Checking your passkey…', false);
      return post(btn, verifyUrl, { credential: credentialJson(cred) });
    }).then(finish);
  }

  function initSignIn(btn) {
    btn.addEventListener('click', function () {
      btn.disabled = true;
      say(btn, 'Follow the prompt from your device or browser…', false);
      signIn(btn, 'modal').catch(function (err) {
        say(btn, friendly(err), true);
      }).finally(function () {
        btn.disabled = false;
      });
    });

    // Autofill: offer passkeys in the username field's suggestions.
    if (document.querySelector('input[autocomplete~="webauthn"]') &&
        typeof PublicKeyCredential.isConditionalMediationAvailable === 'function') {
      PublicKeyCredential.isConditionalMediationAvailable().then(function (ok) {
        if (ok) {
          signIn(btn, 'conditional').catch(function (err) {
            if (err && err.name !== 'AbortError') {
              say(btn, friendly(err), true);
            }
          });
        }
      });
    }
  }

  // --- register --------------------------------------------------------------

  function initRegister(btn) {
    btn.addEventListener('click', function () {
      const nameSel = btn.getAttribute('data-name-input');
      const nameInput = nameSel ? document.querySelector(nameSel) : null;
      btn.disabled = true;
      say(btn, 'Follow the prompt from your device or browser…', false);

      post(btn, btn.getAttribute('data-options-url')).then(function (data) {
        return navigator.credentials.create({ publicKey: creationOptions(data.options) });
      }).then(function (cred) {
        say(btn, 'Saving your passkey…', false);
        return post(btn, btn.getAttribute('data-verify-url'), {
          credential: credentialJson(cred),
          name: nameInput ? nameInput.value : ''
        });
      }).then(finish).catch(function (err) {
        say(btn, friendly(err), true);
        btn.disabled = false;
      });
    });
  }

  // --- boot ------------------------------------------------------------------

  function boot() {
    // <form data-passkey-confirm="Remove it?"> asks before submitting (e.g. removing a passkey).
    document.querySelectorAll('form[data-passkey-confirm]').forEach(function (form) {
      form.addEventListener('submit', function (event) {
        if (!window.confirm(form.getAttribute('data-passkey-confirm'))) {
          event.preventDefault();
        }
      });
    });

    const signinButtons = document.querySelectorAll('[data-passkey-signin]');
    const registerButtons = document.querySelectorAll('[data-passkey-register]');

    if (!supported) {
      document.querySelectorAll('[data-passkey-signin], [data-passkey-register]').forEach(function (el) {
        el.disabled = true;
        say(el, 'This browser does not support passkeys.', true);
      });
      return;
    }

    signinButtons.forEach(initSignIn);
    registerButtons.forEach(initRegister);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
