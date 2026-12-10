<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

use Ctrlweb\Anonito\Support\EnvironmentFile;

/**
 * X-Wing key pair of a test environment (workstation or test server): the secret key
 * (32-byte seed) stays in the `.env` (ANONITO_SECRET_KEY), the public key is declared to
 * anonito so that the source wraps the chunk key for it.
 */
final class WorkstationKey
{
    public const string ENV = 'ANONITO_SECRET_KEY';

    public function __construct(
        private readonly Kem $kem,
        private readonly EnvironmentFile $env,
    ) {}

    /**
     * The saved key pair, or null if this workstation does not have one yet.
     */
    public function current(): ?KeyPair
    {
        $configured = config('anonito.encryption.secret_key');

        if (! is_string($configured) || $configured === '') {
            return null;
        }

        $seed = str_starts_with($configured, 'base64:') ? base64_decode(substr($configured, 7), true) : false;

        if (! is_string($seed) || strlen($seed) !== Kem::SECRET_KEY_BYTES) {
            throw new EncryptionException(self::ENV.' is unreadable: expected 32 bytes in base64 (base64:…).');
        }

        return $this->kem->keyPairFromSeed($seed);
    }

    public function generate(): KeyPair
    {
        return $this->kem->generateKeyPair();
    }

    /**
     * Saves the secret key in the `.env` and in the current configuration.
     */
    public function save(KeyPair $keyPair): void
    {
        $encoded = 'base64:'.base64_encode($keyPair->secretKey);

        $this->env->set(self::ENV, $encoded);
        config()->set('anonito.encryption.secret_key', $encoded);
    }

    public function publicKey(KeyPair $keyPair): string
    {
        return PublicKeyFormat::encode($keyPair->publicKey);
    }

    /**
     * Unwraps the chunk key of a snapshot wrapped for this workstation.
     */
    public function unwrapChunkCipher(string $wrappedKey): ChunkCipher
    {
        $keyPair = $this->current();

        if ($keyPair === null) {
            throw new EncryptionException('This workstation has no encryption key ('.self::ENV.'): run php artisan anonito:key.');
        }

        return new ChunkCipher((new KeyWrapper($this->kem))->unwrap($wrappedKey, $keyPair->secretKey));
    }
}
