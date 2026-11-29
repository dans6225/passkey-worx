<?php

declare(strict_types=1);

namespace PasskeyWorx;

use PasskeyWorx\Store\ChallengeStore;
use PasskeyWorx\Store\CredentialStore;
use PasskeyWorx\Store\StoredPasskey;
use Symfony\Component\Serializer\Encoder\JsonEncode;
use Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * The two passkey ceremonies, each in two steps:
 *
 *   Registration (a signed-in user adds a passkey)
 *     registrationOptions() -> browser navigator.credentials.create() -> verifyRegistration()
 *   Sign-in (anyone; the passkey identifies the user)
 *     signInOptions()       -> browser navigator.credentials.get()    -> verifySignIn()
 *
 * Options go to the browser as JSON-ready arrays; the browser's response comes
 * back as the JSON string from js/passkey-worx.js. Each options call stores its
 * challenge in the ChallengeStore and each verify call takes it back out, so a
 * challenge works once. The host app supplies storage and decides what a
 * successful sign-in means (usually: log the user in).
 */
final class PasskeyServer
{
    private const REGISTER = 'passkey-register';
    private const SIGN_IN  = 'passkey-sign-in';

    /** Largest browser response accepted, in bytes. Real ones are a few KB. */
    private const MAX_RESPONSE_BYTES = 65_536;

    private readonly SerializerInterface $serializer;
    private readonly CeremonyStepManagerFactory $ceremonies;

    public function __construct(
        private readonly PasskeyConfig $config,
        private readonly CredentialStore $credentials,
        private readonly ChallengeStore $challenges,
        private readonly ?\Closure $clock = null,
    ) {
        $attestation      = new AttestationStatementSupportManager([new NoneAttestationStatementSupport()]);
        $this->serializer = (new WebauthnSerializerFactory($attestation))->create();

        $this->ceremonies = new CeremonyStepManagerFactory();
        $this->ceremonies->setAttestationStatementSupportManager($attestation);
        $this->ceremonies->setAllowedOrigins($config->origins);
    }

    // --- registration ----------------------------------------------------

    /**
     * Options for adding a passkey to an existing account.
     *
     * @param string $userId      the app's id for the user (never sent to the browser)
     * @param string $userName    what the device shows to tell accounts apart, e.g. a username or email
     * @param string $displayName a friendlier label, e.g. the person's name
     *
     * @return array<string,mixed> JSON-ready PublicKeyCredentialCreationOptions
     */
    public function registrationOptions(string $userId, string $userName, string $displayName = ''): array
    {
        $existing = $this->credentials->forUser($userId);
        $handle   = $this->credentials->userHandleFor($userId);
        $handle   = $handle !== null ? Base64Url::decode($handle) : random_bytes(32);

        $options = PublicKeyCredentialCreationOptions::create(
            rp: PublicKeyCredentialRpEntity::create($this->config->rpName, $this->config->rpId),
            user: PublicKeyCredentialUserEntity::create(
                mb_substr($userName, 0, 64),
                $handle,
                mb_substr($displayName !== '' ? $displayName : $userName, 0, 64),
            ),
            challenge: random_bytes($this->config->challengeBytes),
            pubKeyCredParams: [
                PublicKeyCredentialParameters::createPk(-7),   // ES256: what almost every authenticator uses
                PublicKeyCredentialParameters::createPk(-257), // RS256: Windows Hello on older machines
            ],
            authenticatorSelection: AuthenticatorSelectionCriteria::create(
                userVerification: $this->config->userVerification,
                residentKey: $this->config->residentKey,
            ),
            attestation: PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            // Stops the same device registering twice for this user.
            excludeCredentials: array_map(
                static fn (StoredPasskey $p): PublicKeyCredentialDescriptor => PublicKeyCredentialDescriptor::create(
                    PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                    Base64Url::decode($p->credentialId),
                    $p->transports,
                ),
                $existing,
            ),
            timeout: $this->config->timeoutMs,
        );

        return $this->issue(self::REGISTER, $options);
    }

    /**
     * Checks the browser's response to registrationOptions() and stores the new passkey.
     *
     * @throws PasskeyException
     */
    public function verifyRegistration(string $responseJson, string $userId, string $name): StoredPasskey
    {
        $options = $this->pending(self::REGISTER, PublicKeyCredentialCreationOptions::class);
        $pkc     = $this->credential($responseJson);

        if (! $pkc->response instanceof AuthenticatorAttestationResponse) {
            throw PasskeyException::badRequest();
        }

        // The options belong to whoever asked for them; make sure it is still the same user.
        $expectedHandle = $this->credentials->userHandleFor($userId);
        if ($expectedHandle !== null && ! hash_equals(Base64Url::decode($expectedHandle), $options->user->id)) {
            throw PasskeyException::badRequest();
        }

        try {
            $record = AuthenticatorAttestationResponseValidator::create($this->ceremonies->creationCeremony())
                ->check($pkc->response, $options, $this->config->rpId);
        } catch (\Throwable $e) {
            throw PasskeyException::rejected($e);
        }

        $credentialId = Base64Url::encode($record->publicKeyCredentialId);
        if ($this->credentials->findByCredentialId($credentialId) !== null) {
            throw PasskeyException::duplicate();
        }

        $passkey = new StoredPasskey(
            userId: $userId,
            credentialId: $credentialId,
            userHandle: Base64Url::encode($record->userHandle),
            record: $this->encodeRecord($record),
            name: self::cleanName($name),
            createdAt: $this->now(),
            transports: array_values(array_filter($pkc->response->transports, 'is_string')),
            backedUp: (bool) $record->backupStatus,
        );
        $this->credentials->add($passkey);

        return $passkey;
    }

    // --- sign-in ---------------------------------------------------------

    /**
     * Options for signing in. No user is named: the browser lists the passkeys
     * it holds for this site and the chosen one identifies the account.
     *
     * @return array<string,mixed> JSON-ready PublicKeyCredentialRequestOptions
     */
    public function signInOptions(): array
    {
        $options = PublicKeyCredentialRequestOptions::create(
            challenge: random_bytes($this->config->challengeBytes),
            rpId: $this->config->rpId,
            userVerification: $this->config->userVerification,
            timeout: $this->config->timeoutMs,
        );

        return $this->issue(self::SIGN_IN, $options);
    }

    /**
     * Checks the browser's response to signInOptions(). On success returns the
     * passkey used (its userId says who signed in) and records the use.
     *
     * @throws PasskeyException
     */
    public function verifySignIn(string $responseJson): StoredPasskey
    {
        $options = $this->pending(self::SIGN_IN, PublicKeyCredentialRequestOptions::class);
        $pkc     = $this->credential($responseJson);

        if (! $pkc->response instanceof AuthenticatorAssertionResponse) {
            throw PasskeyException::badRequest();
        }

        $stored = $this->credentials->findByCredentialId(Base64Url::encode($pkc->rawId));
        if ($stored === null) {
            throw PasskeyException::unknown();
        }

        try {
            $record = AuthenticatorAssertionResponseValidator::create($this->ceremonies->requestCeremony())
                ->check($this->decodeRecord($stored->record), $pkc->response, $options, $this->config->rpId, null);
        } catch (\Throwable $e) {
            throw PasskeyException::rejected($e);
        }

        $used = $stored->withRecord($this->encodeRecord($record), $this->now(), (bool) $record->backupStatus);
        $this->credentials->touch($used);

        return $used;
    }

    // --- helpers -----------------------------------------------------------

    /** A passkey label: trimmed, single-line, no markup, at most 60 characters. */
    public static function cleanName(string $name): string
    {
        $name = trim((string) preg_replace('/\s+/u', ' ', strip_tags($name)));

        return $name !== '' ? mb_substr($name, 0, 60) : 'Passkey';
    }

    /** @return array<string,mixed> */
    private function issue(string $purpose, PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions $options): array
    {
        $json = $this->serializer->serialize($options, 'json', [
            AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
            JsonEncode::OPTIONS                        => JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        ]);
        $this->challenges->put($purpose, $json);

        return json_decode($json, true, 32, JSON_THROW_ON_ERROR);
    }

    /**
     * @template T of object
     * @param class-string<T> $class
     * @return T
     */
    private function pending(string $purpose, string $class): object
    {
        $json = $this->challenges->take($purpose);
        if ($json === null) {
            throw PasskeyException::badRequest('This passkey request has expired. Try again.');
        }

        return $this->serializer->deserialize($json, $class, 'json');
    }

    private function credential(string $responseJson): PublicKeyCredential
    {
        if ($responseJson === '' || strlen($responseJson) > self::MAX_RESPONSE_BYTES) {
            throw PasskeyException::badRequest();
        }

        try {
            $pkc = $this->serializer->deserialize($responseJson, PublicKeyCredential::class, 'json');
        } catch (\Throwable $e) {
            throw PasskeyException::badRequest(previous: $e);
        }

        return $pkc instanceof PublicKeyCredential ? $pkc : throw PasskeyException::badRequest();
    }

    private function encodeRecord(CredentialRecord $record): string
    {
        return $this->serializer->serialize($record, 'json', [JsonEncode::OPTIONS => JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES]);
    }

    private function decodeRecord(string $json): CredentialRecord
    {
        try {
            return $this->serializer->deserialize($json, CredentialRecord::class, 'json');
        } catch (\Throwable $e) {
            throw PasskeyException::rejected($e);
        }
    }

    private function now(): \DateTimeImmutable
    {
        return $this->clock !== null ? ($this->clock)() : new \DateTimeImmutable();
    }
}
