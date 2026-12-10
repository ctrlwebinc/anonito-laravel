<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

use Exception;
use ParagonIE\PQCrypto\Compat;

/**
 * X-Wing through the `pqcrypto` Rust extension (paragonie/ext-pqcrypto), faster. Goes through
 * the pqcrypto_compat facade, which delegates to the extension when it is loaded.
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
            throw new EncryptionException('The pqcrypto PHP extension is not loaded.');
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
            throw new EncryptionException('Unable to generate the X-Wing key pair.', previous: $exception);
        }

        return new KeyPair($secretKey->bytes(), $publicKey->bytes());
    }

    public function keyPairFromSeed(#[\SensitiveParameter] string $seed): KeyPair
    {
        $this->assertSecretKey($seed);

        try {
            [, $publicKey] = Compat::xwing_seed_keypair($seed);
        } catch (Exception $exception) {
            throw new EncryptionException('Unable to derive the X-Wing key pair.', previous: $exception);
        }

        return new KeyPair($seed, $publicKey->bytes());
    }

    public function encapsulate(string $publicKey): Encapsulation
    {
        $this->assertPublicKey($publicKey);

        try {
            $result = Compat::xwing_encaps($publicKey);
        } catch (Exception $exception) {
            throw new EncryptionException('X-Wing encapsulation failed.', previous: $exception);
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
            throw new EncryptionException('X-Wing decapsulation failed.', previous: $exception);
        }
    }
}
