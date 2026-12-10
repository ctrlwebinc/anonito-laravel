<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Mécanisme d'encapsulation de clé X-Wing (ML-KEM-768 + X25519).
 *
 * La source et les postes de test peuvent utiliser des implémentations différentes :
 * chacune doit produire les mêmes octets que les vecteurs de test officiels.
 */
interface Kem
{
    public const int SECRET_KEY_BYTES = 32;

    public const int PUBLIC_KEY_BYTES = 1216;

    public const int CIPHERTEXT_BYTES = 1120;

    public const int SHARED_SECRET_BYTES = 32;

    /**
     * Nom court de l'implémentation, pour les messages et le diagnostic.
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
