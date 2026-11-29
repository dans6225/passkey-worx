<?php

declare(strict_types=1);

namespace PasskeyWorx\Store;

/** In-memory ChallengeStore for tests, or to wrap an array a framework already persists (e.g. $_SESSION). */
final class ArrayChallengeStore implements ChallengeStore
{
    /** @param array<string,string> $slots */
    public function __construct(private array &$slots = [])
    {
    }

    public function put(string $purpose, string $optionsJson): void
    {
        $this->slots[$purpose] = $optionsJson;
    }

    public function take(string $purpose): ?string
    {
        $value = $this->slots[$purpose] ?? null;
        unset($this->slots[$purpose]);

        return $value;
    }
}
