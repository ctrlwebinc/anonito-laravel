<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Contrôle des tailles avant l'appel à l'implémentation, pour que toutes rejettent les
 * mêmes entrées avec la même erreur.
 *
 * @phpstan-require-implements Kem
 */
trait ChecksXWingSizes
{
    private function assertSecretKey(#[\SensitiveParameter] string $secretKey): void
    {
        if (strlen($secretKey) !== Kem::SECRET_KEY_BYTES) {
            throw new EncryptionException('La clé secrète X-Wing doit faire '.Kem::SECRET_KEY_BYTES.' octets.');
        }
    }

    private function assertPublicKey(string $publicKey): void
    {
        if (strlen($publicKey) !== Kem::PUBLIC_KEY_BYTES) {
            throw new EncryptionException('La clé publique X-Wing doit faire '.Kem::PUBLIC_KEY_BYTES.' octets.');
        }
    }

    private function assertCiphertext(string $ciphertext): void
    {
        if (strlen($ciphertext) !== Kem::CIPHERTEXT_BYTES) {
            throw new EncryptionException('Le chiffré X-Wing doit faire '.Kem::CIPHERTEXT_BYTES.' octets.');
        }
    }
}
