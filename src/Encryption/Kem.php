<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * X-Wing key encapsulation mechanism (ML-KEM-768 + X25519).
 *
 * The source and the test workstations may use different implementations: each one must
 * produce the same bytes as the official test vectors.
 */
interface Kem
{
    public const int SECRET_KEY_BYTES = 32;

    public const int PUBLIC_KEY_BYTES = 1216;

    public const int CIPHERTEXT_BYTES = 1120;

    public const int SHARED_SECRET_BYTES = 32;

    /**
     * Short name of the implementation, for messages and diagnostics.
     */
    public function name(): string;

    /**
     * @throws EncryptionException
     */
    public function generateKeyPair(): KeyPair;

    /**
     * @throws EncryptionException
     */
    public function keyPairFromSeed(#[\SensitiveParameter] string $seed): KeyPair;

    /**
     * @throws EncryptionException
     */
    public function encapsulate(string $publicKey): Encapsulation;

    /**
     * @throws EncryptionException
     */
    public function decapsulate(#[\SensitiveParameter] string $secretKey, string $ciphertext): string;
}
