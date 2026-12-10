<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

use SodiumException;

/**
 * Native sodium X-Wing (PHP 8.6 and later, built with libsodium 1.0.22 or newer): the
 * battle-tested libsodium code, with no PHP dependency.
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
            throw new EncryptionException('This PHP build does not provide X-Wing in sodium (PHP 8.6 and libsodium 1.0.22 required).');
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
            throw new EncryptionException('Unable to generate the X-Wing key pair.', previous: $exception);
        }
    }

    public function keyPairFromSeed(#[\SensitiveParameter] string $seed): KeyPair
    {
        $this->assertSecretKey($seed);

        try {
            $keyPair = sodium_crypto_kem_seed_keypair($seed);

            return new KeyPair(sodium_crypto_kem_secretkey($keyPair), sodium_crypto_kem_publickey($keyPair));
        } catch (SodiumException $exception) {
            throw new EncryptionException('Unable to derive the X-Wing key pair.', previous: $exception);
        }
    }

    public function encapsulate(string $publicKey): Encapsulation
    {
        $this->assertPublicKey($publicKey);

        try {
            [$ciphertext, $sharedSecret] = sodium_crypto_kem_enc($publicKey);
        } catch (SodiumException $exception) {
            throw new EncryptionException('X-Wing encapsulation failed.', previous: $exception);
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
            throw new EncryptionException('X-Wing decapsulation failed.', previous: $exception);
        }
    }
}
