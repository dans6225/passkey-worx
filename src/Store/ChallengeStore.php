<?php

declare(strict_types=1);

namespace PasskeyWorx\Store;

/**
 * Holds the options of a ceremony between the two requests that make it up
 * (options, then the browser's response). Typically the session.
 *
 * take() must remove what it returns: a challenge is good for one attempt only.
 */
interface ChallengeStore
{
    public function put(string $purpose, string $optionsJson): void;

    public function take(string $purpose): ?string;
}
