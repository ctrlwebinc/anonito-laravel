<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

use Exception;
use ParagonIE\PQCrypto\XWing;
use ParagonIE\PQCrypto\XWing\DecapsulationKey;
use ParagonIE\PQCrypto\XWing\EncapsulationKey;
use Random\RandomException;

/**
 * Pure PHP X-Wing (paragonie/pqcrypto_compat): works everywhere, including without any
 * extension. The X25519 part goes through sodium (or sodium_compat).
 */
final class PhpXWing implements Kem
{
    use ChecksXWingSizes;

    public function name(): string
    {
        return 'php';
    }

    public function generateKeyPair(): KeyPair
    {
        try {
            return $this->keyPairFromSeed(random_bytes(self::SECRET_KEY_BYTES));
        } catch (RandomException $exception) {
            throw new EncryptionException('Unable to generate an X-Wing seed.', previous: $exception);
        }
    }

    public function keyPairFromSeed(#[\SensitiveParameter] string $seed): KeyPair
    {
        $this->assertSecretKey($seed);

        try {
            [, $publicKey] = XWing::generateKeypairFromSeed($seed);
        } catch (Exception $exception) {
            throw new EncryptionException('Unable to derive the X-Wing key pair.', previous: $exception);
        }

        return new KeyPair($seed, $publicKey->bytes());
    }

    public function encapsulate(string $publicKey): Encapsulation
    {
        $this->assertPublicKey($publicKey);

        try {
            $result = XWing::encapsulate(new EncapsulationKey($publicKey));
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
            return XWing::decapsulate(new DecapsulationKey($secretKey), $ciphertext);
        } catch (Exception $exception) {
            throw new EncryptionException('X-Wing decapsulation failed.', previous: $exception);
        }
    }
}
