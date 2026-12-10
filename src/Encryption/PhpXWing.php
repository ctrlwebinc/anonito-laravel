<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

use Exception;
use ParagonIE\PQCrypto\XWing;
use ParagonIE\PQCrypto\XWing\DecapsulationKey;
use ParagonIE\PQCrypto\XWing\EncapsulationKey;
use Random\RandomException;

/**
 * X-Wing en PHP pur (paragonie/pqcrypto_compat) : fonctionne partout, y compris sans
 * extension. La partie X25519 passe par sodium (ou sodium_compat).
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
            throw new EncryptionException('Impossible de tirer une graine X-Wing.', previous: $exception);
        }
    }

    public function keyPairFromSeed(#[\SensitiveParameter] string $seed): KeyPair
    {
        $this->assertSecretKey($seed);

        try {
            [, $publicKey] = XWing::generateKeypairFromSeed($seed);
        } catch (Exception $exception) {
            throw new EncryptionException('Impossible de dériver la paire de clés X-Wing.', previous: $exception);
        }

        return new KeyPair($seed, $publicKey->bytes());
    }

    public function encapsulate(string $publicKey): Encapsulation
    {
        $this->assertPublicKey($publicKey);

        try {
            $result = XWing::encapsulate(new EncapsulationKey($publicKey));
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
            return XWing::decapsulate(new DecapsulationKey($secretKey), $ciphertext);
        } catch (Exception $exception) {
            throw new EncryptionException('Décapsulation X-Wing impossible.', previous: $exception);
        }
    }
}
