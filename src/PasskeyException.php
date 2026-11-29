<?php

declare(strict_types=1);

namespace PasskeyWorx;

/**
 * A ceremony failed. getMessage() is safe to show the visitor (it never
 * contains internals); getPrevious() keeps the underlying error for logs.
 */
final class PasskeyException extends \RuntimeException
{
    public const BAD_REQUEST = 'bad_request';   // malformed input, or no ceremony in progress
    public const UNKNOWN     = 'unknown';       // the passkey is not registered here
    public const REJECTED    = 'rejected';      // the response failed verification
    public const DUPLICATE   = 'duplicate';     // this passkey is already registered

    public function __construct(public readonly string $reason, string $message, ?\Throwable $previous = null)
    {
        parent::__construct($message, 0, $previous);
    }

    public static function badRequest(string $message = 'The passkey request was not valid. Try again.', ?\Throwable $previous = null): self
    {
        return new self(self::BAD_REQUEST, $message, $previous);
    }

    public static function unknown(): self
    {
        return new self(self::UNKNOWN, 'That passkey is not registered on this site.');
    }

    public static function rejected(?\Throwable $previous = null): self
    {
        return new self(self::REJECTED, 'The passkey could not be verified. Try again.', $previous);
    }

    public static function duplicate(): self
    {
        return new self(self::DUPLICATE, 'That passkey is already registered.');
    }
}
