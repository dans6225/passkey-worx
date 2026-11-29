<?php

declare(strict_types=1);

namespace PasskeyWorx;

use ParagonIE\ConstantTime\Base64UrlSafe;

/** Unpadded base64url, the encoding WebAuthn uses for binary values in JSON. */
final class Base64Url
{
    public static function encode(string $binary): string
    {
        return Base64UrlSafe::encodeUnpadded($binary);
    }

    /** @throws PasskeyException when the input is not base64url */
    public static function decode(string $encoded): string
    {
        try {
            return Base64UrlSafe::decodeNoPadding(rtrim($encoded, '='));
        } catch (\Throwable) {
            throw PasskeyException::badRequest('A value was not valid base64url.');
        }
    }
}
