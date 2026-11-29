<?php

declare(strict_types=1);

namespace PasskeyWorx\Testing;

use PasskeyWorx\Base64Url;

/**
 * A software passkey authenticator for automated tests: it answers the
 * options from PasskeyServer exactly as a browser + device would, with real
 * P-256 keys and signatures, so tests can run whole ceremonies without a
 * browser. "none" attestation, ES256 only.
 *
 * Never use this outside tests: its private keys live in memory.
 */
final class SoftAuthenticator
{
    public const AAGUID = "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    /** @var array<string,array{key:\OpenSSLAsymmetricKey,userHandle:string,rpId:string,count:int}> keyed by raw credential id */
    private array $credentials = [];

    public function __construct(
        private string $origin,
        public bool $userVerified = true,
        public bool $backedUp = false,
    ) {
    }

    /**
     * Answers registration options (as PasskeyServer::registrationOptions() returns them).
     *
     * @param array<string,mixed> $options
     *
     * @return string the browser's response JSON
     */
    public function create(array $options, ?string $origin = null): string
    {
        $rpId       = (string) $options['rp']['id'];
        $userHandle = Base64Url::decode((string) $options['user']['id']);
        $credId     = random_bytes(32);
        $key        = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);

        $this->credentials[$credId] = ['key' => $key, 'userHandle' => $userHandle, 'rpId' => $rpId, 'count' => 0];

        $authData = hash('sha256', $rpId, true)
            . chr($this->flags(attested: true))
            . pack('N', 0)
            . self::AAGUID
            . pack('n', strlen($credId)) . $credId
            . self::coseKey($key);

        $attestationObject = self::cbor(['fmt' => 'none', 'attStmt' => [], 'authData' => new CborBytes($authData)]);
        $clientData        = $this->clientData('webauthn.create', (string) $options['challenge'], $origin);

        return json_encode([
            'id'       => Base64Url::encode($credId),
            'rawId'    => Base64Url::encode($credId),
            'type'     => 'public-key',
            'response' => [
                'clientDataJSON'    => Base64Url::encode($clientData),
                'attestationObject' => Base64Url::encode($attestationObject),
                'transports'        => ['internal'],
            ],
            'clientExtensionResults'  => new \stdClass(),
            'authenticatorAttachment' => 'platform',
        ], JSON_THROW_ON_ERROR);
    }

    /**
     * Answers sign-in options (as PasskeyServer::signInOptions() returns them)
     * with the most recently created credential, or the one given.
     *
     * @param array<string,mixed> $options
     *
     * @return string the browser's response JSON
     */
    public function get(array $options, ?string $credentialId = null, ?string $origin = null): string
    {
        $credId = $credentialId !== null ? Base64Url::decode($credentialId) : array_key_last($this->credentials);
        $cred   = $this->credentials[$credId] ?? throw new \LogicException('No such credential in this authenticator.');

        $this->credentials[$credId]['count'] = ++$cred['count'];

        $authData   = hash('sha256', (string) $options['rpId'], true) . chr($this->flags(attested: false)) . pack('N', $cred['count']);
        $clientData = $this->clientData('webauthn.get', (string) $options['challenge'], $origin);

        openssl_sign($authData . hash('sha256', $clientData, true), $signature, $cred['key'], OPENSSL_ALGO_SHA256);

        return json_encode([
            'id'       => Base64Url::encode($credId),
            'rawId'    => Base64Url::encode($credId),
            'type'     => 'public-key',
            'response' => [
                'clientDataJSON'    => Base64Url::encode($clientData),
                'authenticatorData' => Base64Url::encode($authData),
                'signature'         => Base64Url::encode($signature),
                'userHandle'        => Base64Url::encode($cred['userHandle']),
            ],
            'clientExtensionResults'  => new \stdClass(),
            'authenticatorAttachment' => 'platform',
        ], JSON_THROW_ON_ERROR);
    }

    /** The base64url id of the most recently created credential. */
    public function lastCredentialId(): string
    {
        return Base64Url::encode((string) array_key_last($this->credentials));
    }

    private function flags(bool $attested): int
    {
        $flags = 0x01;                                   // UP: user present
        $flags |= $this->userVerified ? 0x04 : 0;        // UV: user verified
        $flags |= $this->backedUp ? 0x08 | 0x10 : 0;     // BE + BS: synced passkey

        return $flags | ($attested ? 0x40 : 0);          // AT: attested credential data follows
    }

    private function clientData(string $type, string $challenge, ?string $origin): string
    {
        return json_encode([
            'type'        => $type,
            'challenge'   => $challenge,
            'origin'      => $origin ?? $this->origin,
            'crossOrigin' => false,
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    /** The EC2 public key as a COSE_Key map: kty 2, alg -7 (ES256), crv 1 (P-256), x, y. */
    private static function coseKey(\OpenSSLAsymmetricKey $key): string
    {
        $ec = openssl_pkey_get_details($key)['ec'];

        return self::cbor([
            1  => 2,
            3  => -7,
            -1 => 1,
            -2 => new CborBytes(str_pad($ec['x'], 32, "\0", STR_PAD_LEFT)),
            -3 => new CborBytes(str_pad($ec['y'], 32, "\0", STR_PAD_LEFT)),
        ]);
    }

    /** Minimal CBOR encoder: ints, text, CborBytes and maps, which is all WebAuthn needs here. */
    private static function cbor(mixed $value): string
    {
        return match (true) {
            $value instanceof CborBytes => self::head(2, strlen($value->bytes)) . $value->bytes,
            is_int($value)              => $value >= 0 ? self::head(0, $value) : self::head(1, -1 - $value),
            is_string($value)           => self::head(3, strlen($value)) . $value,
            is_array($value)            => self::head(5, count($value)) . implode('', array_map(
                static fn ($k, $v): string => self::cbor($k) . self::cbor($v),
                array_keys($value),
                $value,
            )),
            default => throw new \LogicException('Unsupported CBOR value.'),
        };
    }

    private static function head(int $major, int $n): string
    {
        $m = $major << 5;

        return match (true) {
            $n < 24      => chr($m | $n),
            $n < 0x100   => chr($m | 24) . chr($n),
            $n < 0x10000 => chr($m | 25) . pack('n', $n),
            default      => chr($m | 26) . pack('N', $n),
        };
    }
}
