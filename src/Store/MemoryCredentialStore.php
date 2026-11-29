<?php

declare(strict_types=1);

namespace PasskeyWorx\Store;

/** In-memory CredentialStore for tests and examples. */
final class MemoryCredentialStore implements CredentialStore
{
    /** @var array<string,StoredPasskey> keyed by credentialId */
    private array $passkeys = [];

    public function findByCredentialId(string $credentialId): ?StoredPasskey
    {
        return $this->passkeys[$credentialId] ?? null;
    }

    public function forUser(string $userId): array
    {
        return array_values(array_filter($this->passkeys, static fn (StoredPasskey $p): bool => $p->userId === $userId));
    }

    public function userHandleFor(string $userId): ?string
    {
        return ($this->forUser($userId)[0] ?? null)?->userHandle;
    }

    public function add(StoredPasskey $passkey): void
    {
        $this->passkeys[$passkey->credentialId] = $passkey;
    }

    public function touch(StoredPasskey $passkey): void
    {
        $this->passkeys[$passkey->credentialId] = $passkey;
    }
}
