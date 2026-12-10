<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Checks sizes before calling the implementation, so that every implementation rejects the
 * same inputs with the same error.
 *
 * @phpstan-require-implements Kem
 */
trait ChecksXWingSizes
{
    private function assertSecretKey(#[\SensitiveParameter] string $secretKey): void
    {
        if (strlen($secretKey) !== Kem::SECRET_KEY_BYTES) {
            throw new EncryptionException('The X-Wing secret key must be '.Kem::SECRET_KEY_BYTES.' bytes long.');
        }
    }

    private function assertPublicKey(string $publicKey): void
    {
        if (strlen($publicKey) !== Kem::PUBLIC_KEY_BYTES) {
            throw new EncryptionException('The X-Wing public key must be '.Kem::PUBLIC_KEY_BYTES.' bytes long.');
        }
    }

    private function assertCiphertext(string $ciphertext): void
    {
        if (strlen($ciphertext) !== Kem::CIPHERTEXT_BYTES) {
            throw new EncryptionException('The X-Wing ciphertext must be '.Kem::CIPHERTEXT_BYTES.' bytes long.');
        }
    }
}
