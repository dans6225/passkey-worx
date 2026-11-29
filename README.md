# passkey-worx

Framework-agnostic passkey (WebAuthn) sign-in for PHP: the server side of the two passkey
ceremonies, storage contracts, and a small dependency-free browser client. Cryptography is
done by [`web-auth/webauthn-lib`](https://github.com/web-auth/webauthn-lib); nothing here
hand-rolls it.

Framework connectors build on this package:

- [`dans6225/passkey-worx-ci4`](https://github.com/dans6225/passkey-worx-ci4) for CodeIgniter 4 + Shield.
- Laravel and plain-PHP connectors may follow.

## What it does

- **Passwordless sign-in.** The browser offers the passkeys it holds for the site, with no
  username first. Browsers that support it also show them in the username field's autofill.
- **Two factors in one step.** User verification is required by default, so the device checks
  a fingerprint, face or PIN. A passkey sign-in can therefore stand in for password + TOTP.
- **No device fingerprinting.** Attestation is `none`, so any passkey provider works
  (Windows Hello, Apple, Google, 1Password, security keys).
- **Private user handles.** Each user gets a random 32-byte WebAuthn user handle, never their
  database id.

## Pieces

| Class | Role |
|---|---|
| `PasskeyConfig` | Relying party id and name, allowed origins, timeouts. Immutable; build it per request from your own settings. |
| `PasskeyServer` | `registrationOptions()` / `verifyRegistration()` and `signInOptions()` / `verifySignIn()`. |
| `Store\CredentialStore` | Your storage for registered passkeys. Rows hold base64url ids plus the credential record as JSON. |
| `Store\ChallengeStore` | Holds a ceremony's options between its two requests (normally the session). `take()` must remove the value. |
| `PasskeyException` | Every failure; `getMessage()` is safe to show the visitor, and `reason` is one of `bad_request`, `unknown`, `rejected`, `duplicate`. |
| `Testing\SoftAuthenticator` | A software authenticator that answers options with real P-256 keys and signatures, so whole ceremonies can be tested without a browser. Tests only. |
| `js/passkey-worx.js` | Browser client, wired by `data-*` attributes; works under a strict CSP. See the comment at its top. |

## Flow

```php
$server = new PasskeyServer($config, $credentialStore, $challengeStore);

// Signed-in user adds a passkey
return json(['ok' => true, 'options' => $server->registrationOptions($userId, $email, $name)]);
// ...then, with the browser's reply
$server->verifyRegistration($body['credential'] as JSON string, $userId, $body['name']);

// Anyone signs in
return json(['ok' => true, 'options' => $server->signInOptions()]);
// ...then
$passkey = $server->verifySignIn($credentialJson);   // $passkey->userId says who
// your framework logs that user in
```

Throttle the two sign-in endpoints like any other login route.

## Testing

```bash
composer install
vendor/bin/phpunit
```
