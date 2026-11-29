<?php

declare(strict_types=1);

namespace PasskeyWorx\Store;

/**
 * Where registered passkeys live. Each framework connector implements this
 * against its own database layer; the package never runs SQL itself.
 *
 * User ids are strings here so any primary key type fits.
 */
interface CredentialStore
{
    public function findByCredentialId(string $credentialId): ?StoredPasskey;

    /** @return list<StoredPasskey> */
    public function forUser(string $userId): array;

    /**
     * The WebAuthn user handle already used for this user's passkeys, or null
     * if they have none yet (a new random one is then created).
     */
    public function userHandleFor(string $userId): ?string;

    public function add(StoredPasskey $passkey): void;

    /** Saves the updated record and last-used time after a successful sign-in. */
    public function touch(StoredPasskey $passkey): void;
}
