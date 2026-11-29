<?php

declare(strict_types=1);

namespace PasskeyWorx\Tests;

use PasskeyWorx\Base64Url;
use PasskeyWorx\PasskeyConfig;
use PasskeyWorx\PasskeyException;
use PasskeyWorx\PasskeyServer;
use PasskeyWorx\Store\ArrayChallengeStore;
use PasskeyWorx\Store\MemoryCredentialStore;
use PasskeyWorx\Testing\SoftAuthenticator;
use PHPUnit\Framework\TestCase;

final class PasskeyServerTest extends TestCase
{
    private const ORIGIN = 'https://app.example.com';

    private MemoryCredentialStore $store;
    private PasskeyServer $server;
    private SoftAuthenticator $device;

    protected function setUp(): void
    {
        $this->store  = new MemoryCredentialStore();
        $this->server = $this->server();
        $this->device = new SoftAuthenticator(self::ORIGIN);
    }

    private function server(): PasskeyServer
    {
        return new PasskeyServer(
            new PasskeyConfig('example.com', 'Example', [self::ORIGIN]),
            $this->store,
            new ArrayChallengeStore(),
        );
    }

    private function register(string $userId = '7', string $name = 'Laptop'): void
    {
        $options = $this->server->registrationOptions($userId, 'pat@example.com', 'Pat');
        $this->server->verifyRegistration($this->device->create($options), $userId, $name);
    }

    private function assertRejected(string $reason, callable $fn): void
    {
        try {
            $fn();
            $this->fail('Expected a PasskeyException (' . $reason . ').');
        } catch (PasskeyException $e) {
            $this->assertSame($reason, $e->reason, $e->getMessage() . ' / ' . $e->getPrevious()?->getMessage());
        }
    }

    public function testRegistrationOptionsAreForPasswordlessSignIn(): void
    {
        $options = $this->server->registrationOptions('7', 'pat@example.com', 'Pat');

        $this->assertSame('example.com', $options['rp']['id']);
        $this->assertSame('pat@example.com', $options['user']['name']);
        $this->assertSame(32, strlen(Base64Url::decode($options['user']['id'])));
        $this->assertNotSame('7', Base64Url::decode($options['user']['id']), 'the app user id must not leak');
        $this->assertSame('required', $options['authenticatorSelection']['userVerification']);
        $this->assertSame('required', $options['authenticatorSelection']['residentKey']);
        $this->assertSame([-7, -257], array_column($options['pubKeyCredParams'], 'alg'));
    }

    public function testRegisterThenSignIn(): void
    {
        $this->register('7', '  <b>Work</b>   laptop ');

        $stored = $this->store->forUser('7');
        $this->assertCount(1, $stored);
        $this->assertSame('Work laptop', $stored[0]->name);
        $this->assertSame(['internal'], $stored[0]->transports);

        $options = $this->server->signInOptions();
        $this->assertSame([], $options['allowCredentials'] ?? [], 'sign-in names no user');

        $passkey = $this->server->verifySignIn($this->device->get($options));
        $this->assertSame('7', $passkey->userId);
        $this->assertNotNull($passkey->lastUsedAt);

        // The signature counter moved on and was saved.
        $this->assertStringContainsString('"counter":1', $this->store->findByCredentialId($passkey->credentialId)->record);
    }

    public function testSecondPasskeyReusesTheUserHandleAndExcludesTheFirst(): void
    {
        $this->register('7');
        $options = $this->server->registrationOptions('7', 'pat@example.com');

        $this->assertSame($this->store->forUser('7')[0]->userHandle, $options['user']['id']);
        $this->assertSame([$this->device->lastCredentialId()], array_column($options['excludeCredentials'], 'id'));
    }

    public function testAChallengeWorksOnce(): void
    {
        $this->register();
        $options  = $this->server->signInOptions();
        $response = $this->device->get($options);

        $this->server->verifySignIn($response);
        $this->assertRejected(PasskeyException::BAD_REQUEST, fn () => $this->server->verifySignIn($response));
    }

    public function testSignInWithoutOptionsIsRefused(): void
    {
        $this->register();
        $response = $this->device->get(['rpId' => 'example.com', 'challenge' => Base64Url::encode(random_bytes(32))]);

        $this->assertRejected(PasskeyException::BAD_REQUEST, fn () => $this->server->verifySignIn($response));
    }

    public function testWrongChallengeIsRejected(): void
    {
        $this->register();
        $options              = $this->server->signInOptions();
        $forged               = $options;
        $forged['challenge']  = Base64Url::encode(random_bytes(32));

        $this->assertRejected(PasskeyException::REJECTED, fn () => $this->server->verifySignIn($this->device->get($forged)));
    }

    public function testForeignOriginIsRejected(): void
    {
        $this->register();
        $options = $this->server->signInOptions();

        $this->assertRejected(
            PasskeyException::REJECTED,
            fn () => $this->server->verifySignIn($this->device->get($options, origin: 'https://evil.example.net')),
        );
    }

    public function testUnverifiedUserIsRejected(): void
    {
        $this->register();
        $this->device->userVerified = false;

        $this->assertRejected(PasskeyException::REJECTED, fn () => $this->server->verifySignIn($this->device->get($this->server->signInOptions())));
    }

    public function testRegistrationWithoutUserVerificationIsRejected(): void
    {
        $this->device->userVerified = false;

        $this->assertRejected(PasskeyException::REJECTED, fn () => $this->register());
        $this->assertSame([], $this->store->forUser('7'));
    }

    public function testUnknownPasskeyIsReportedAsUnknown(): void
    {
        $this->register();
        $other = new SoftAuthenticator(self::ORIGIN);
        $other->create($this->server()->registrationOptions('9', 'x@example.com')); // never verified, so never stored

        $this->assertRejected(PasskeyException::UNKNOWN, fn () => $this->server->verifySignIn($other->get($this->server->signInOptions())));
    }

    public function testTamperedSignatureIsRejected(): void
    {
        $this->register();
        $response = json_decode($this->device->get($this->server->signInOptions()), true);
        $sig      = Base64Url::decode($response['response']['signature']);
        $sig[10]  = chr(ord($sig[10]) ^ 0x01);
        $response['response']['signature'] = Base64Url::encode($sig);

        $this->assertRejected(PasskeyException::REJECTED, fn () => $this->server->verifySignIn(json_encode($response)));
    }

    public function testGarbageIsABadRequest(): void
    {
        $this->server->signInOptions();
        $this->assertRejected(PasskeyException::BAD_REQUEST, fn () => $this->server->verifySignIn('{"nope":true}'));
        $this->server->signInOptions();
        $this->assertRejected(PasskeyException::BAD_REQUEST, fn () => $this->server->verifySignIn(str_repeat('x', 70_000)));
    }

    public function testRegistrationIsBoundToTheUserWhoAskedForIt(): void
    {
        $this->register('7');
        $options = $this->server->registrationOptions('7', 'pat@example.com');

        // A different signed-in user tries to finish user 7's registration.
        $this->store->add(new \PasskeyWorx\Store\StoredPasskey('8', 'other', Base64Url::encode(random_bytes(32)), '{}', 'x'));
        $this->assertRejected(PasskeyException::BAD_REQUEST, fn () => $this->server->verifyRegistration($this->device->create($options), '8', 'Mine now'));
    }

    public function testConfigRefusesUnsafeOrigins(): void
    {
        foreach ([['example.com', ['http://example.com']], ['example.com', ['https://example.net']], ['https://example.com', ['https://example.com']]] as [$rp, $origins]) {
            try {
                new PasskeyConfig($rp, 'X', $origins);
                $this->fail('Accepted ' . $rp . ' / ' . implode(',', $origins));
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertInstanceOf(PasskeyConfig::class, new PasskeyConfig('localhost', 'Dev', ['http://localhost:8080']));
    }
}
