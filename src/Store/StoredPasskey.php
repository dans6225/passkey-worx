<?php

declare(strict_types=1);

namespace PasskeyWorx\Store;

/**
 * One registered passkey as a host app stores it.
 *
 * credentialId and userHandle are base64url strings, so they can live in
 * ordinary indexed text columns. record is webauthn-lib's CredentialRecord as
 * JSON (public key, signature counter, flags): the store keeps it verbatim and
 * never needs to understand it.
 */
final class StoredPasskey
{
    public function __construct(
        public readonly string $userId,
        public readonly string $credentialId,
        public readonly string $userHandle,
        public readonly string $record,
        public readonly string $name,
        public readonly ?string $id = null,
        public readonly ?\DateTimeImmutable $createdAt = null,
        public readonly ?\DateTimeImmutable $lastUsedAt = null,
        /** @var list<string> */
        public readonly array $transports = [],
        public readonly bool $backedUp = false,
    ) {
    }

    public function withRecord(string $record, \DateTimeImmutable $usedAt, bool $backedUp): self
    {
        return new self(
            $this->userId, $this->credentialId, $this->userHandle, $record, $this->name,
            $this->id, $this->createdAt, $usedAt, $this->transports, $backedUp,
        );
    }
}
