<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

use Exception;
use ParagonIE\PQCrypto\Compat;

/**
 * X-Wing par l'extension Rust `pqcrypto` (paragonie/ext-pqcrypto), plus rapide. Passe par
 * la façade de pqcrypto_compat, qui délègue à l'extension quand elle est chargée.
 */
final class ExtensionXWing implements Kem
{
    use ChecksXWingSizes;

    public static function isAvailable(): bool
    {
        return extension_loaded('pqcrypto');
    }

    public function __construct()
    {
        if (! self::isAvailable()) {
            throw new EncryptionException("L'extension PHP pqcrypto n'est pas chargée.");
        }
    }

    public function name(): string
    {
        return 'extension';
    }

    public function generateKeyPair(): KeyPair
    {
        try {
            [$secretKey, $publicKey] = Compat::xwing_keygen();
        } catch (Exception $exception) {
            throw new EncryptionException('Impossible de générer la paire de clés X-Wing.', previous: $exception);
        }

        return new KeyPair($secretKey->bytes(), $publicKey->bytes());
    }

    public function keyPairFromSeed(#[\SensitiveParameter] string $seed): KeyPair
    {
        $this->assertSecretKey($seed);

        try {
            [, $publicKey] = Compat::xwing_seed_keypair($seed);
        } catch (Exception $exception) {
            throw new EncryptionException('Impossible de dériver la paire de clés X-Wing.', previous: $exception);
        }

        return new KeyPair($seed, $publicKey->bytes());
    }

    public function encapsulate(string $publicKey): Encapsulation
    {
        $this->assertPublicKey($publicKey);

        try {
            $result = Compat::xwing_encaps($publicKey);
        } catch (Exception $exception) {
            throw new EncryptionException('Encapsulation X-Wing impossible.', previous: $exception);
        }

        return new Encapsulation($result['sharedKey'], $result['ciphertext']);
    }

    public function decapsulate(#[\SensitiveParameter] string $secretKey, string $ciphertext): string
    {
        $this->assertSecretKey($secretKey);
        $this->assertCiphertext($ciphertext);

        try {
            return Compat::xwing_decaps($secretKey, $ciphertext);
        } catch (Exception $exception) {
            throw new EncryptionException('Décapsulation X-Wing impossible.', previous: $exception);
        }
    }
}
