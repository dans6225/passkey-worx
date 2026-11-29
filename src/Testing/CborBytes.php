<?php

declare(strict_types=1);

namespace PasskeyWorx\Testing;

/** Marks a string as a CBOR byte string (major type 2) rather than text. */
final class CborBytes
{
    public function __construct(public readonly string $bytes)
    {
    }
}
