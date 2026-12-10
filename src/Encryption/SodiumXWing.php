<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

use SodiumException;

/**
 * X-Wing natif de sodium (PHP 8.6 et plus, compilé avec libsodium 1.0.22 ou plus récent) :
 * le code éprouvé de libsodium, sans dépendance PHP.
 */
final class SodiumXWing implements Kem
{
    use ChecksXWingSizes;

    public static function isAvailable(): bool
    {
        return function_exists('sodium_crypto_kem_seed_keypair');
    }

    public function __construct()
    {
        if (! self::isAvailable()) {
            throw new EncryptionException('Ce PHP ne fournit pas X-Wing dans sodium (PHP 8.6 et libsodium 1.0.22 requis).');
        }
    }

    public function name(): string
    {
        return 'sodium';
    }

    public function generateKeyPair(): KeyPair
    {
        try {
            $keyPair = sodium_crypto_kem_keypair();

            return new KeyPair(sodium_crypto_kem_secretkey($keyPair), sodium_crypto_kem_publickey($keyPair));
        } catch (SodiumException $exception) {
            throw new EncryptionException('Impossible de générer la paire de clés X-Wing.', previous: $exception);
        }
    }

    public function keyPairFromSeed(#[\SensitiveParameter] string $seed): KeyPair
    {
        $this->assertSecretKey($seed);

        try {
            $keyPair = sodium_crypto_kem_seed_keypair($seed);

            return new KeyPair(sodium_crypto_kem_secretkey($keyPair), sodium_crypto_kem_publickey($keyPair));
        } catch (SodiumException $exception) {
            throw new EncryptionException('Impossible de dériver la paire de clés X-Wing.', previous: $exception);
        }
    }

    public function encapsulate(string $publicKey): Encapsulation
    {
        $this->assertPublicKey($publicKey);

        try {
            [$ciphertext, $sharedSecret] = sodium_crypto_kem_enc($publicKey);
        } catch (SodiumException $exception) {
            throw new EncryptionException('Encapsulation X-Wing impossible.', previous: $exception);
        }

        return new Encapsulation($sharedSecret, $ciphertext);
    }

    public function decapsulate(#[\SensitiveParameter] string $secretKey, string $ciphertext): string
    {
        $this->assertSecretKey($secretKey);
        $this->assertCiphertext($ciphertext);

        try {
            return sodium_crypto_kem_dec($ciphertext, $secretKey);
        } catch (SodiumException $exception) {
            throw new EncryptionException('Décapsulation X-Wing impossible.', previous: $exception);
        }
    }
}
