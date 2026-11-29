<?php

declare(strict_types=1);

namespace PasskeyWorx;

/**
 * Everything the server side needs to run passkey ceremonies, as one
 * immutable value object. A host app builds it per request from its own
 * config (and settings, if it wants them admin-editable).
 *
 * The defaults are chosen for passwordless sign-in:
 *  - userVerification 'required': the device checks a fingerprint, face or PIN,
 *    so a passkey sign-in is two factors on its own (something you have plus
 *    something you are or know) and can stand in for password + TOTP.
 *  - residentKey 'required': the passkey is stored on the device ("discoverable"),
 *    so sign-in needs no username first and the browser can offer it in autofill.
 */
final class PasskeyConfig
{
    /**
     * @param string       $rpId      the relying party id: the site's registrable domain or host, e.g. "example.com"
     * @param string       $rpName    shown by the device when creating a passkey, e.g. "Example"
     * @param list<string> $origins   full origins allowed to run the ceremonies, e.g. ["https://example.com"]
     * @param int          $timeoutMs how long the browser waits for the user, in milliseconds
     */
    public function __construct(
        public readonly string $rpId,
        public readonly string $rpName,
        public readonly array $origins,
        public readonly int $timeoutMs = 120_000,
        public readonly string $userVerification = 'required',
        public readonly string $residentKey = 'required',
        public readonly int $challengeBytes = 32,
    ) {
        if ($rpId === '' || str_contains($rpId, '/') || str_contains($rpId, ':')) {
            throw new \InvalidArgumentException('rpId must be a bare host name such as "example.com".');
        }
        if ($origins === []) {
            throw new \InvalidArgumentException('At least one allowed origin is required.');
        }
        foreach ($origins as $origin) {
            $host = parse_url($origin, PHP_URL_HOST);
            if (! is_string($host) || parse_url($origin, PHP_URL_SCHEME) !== 'https' && $host !== 'localhost') {
                throw new \InvalidArgumentException('Origins must be https:// URLs (http is allowed only for localhost): ' . $origin);
            }
            if ($host !== $rpId && ! str_ends_with($host, '.' . $rpId)) {
                throw new \InvalidArgumentException("Origin {$origin} is not on the relying party domain {$rpId}.");
            }
        }
        if ($challengeBytes < 16) {
            throw new \InvalidArgumentException('Challenges must be at least 16 random bytes.');
        }
    }
}
