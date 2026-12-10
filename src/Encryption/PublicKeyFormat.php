<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Format d'échange des clés publiques avec anonito : `xwing1:` suivi des 1216 octets de la
 * clé en base64 standard.
 */
final class PublicKeyFormat
{
    public const string PREFIX = 'xwing1:';

    public static function encode(string $publicKey): string
    {
        if (strlen($publicKey) !== Kem::PUBLIC_KEY_BYTES) {
            throw new EncryptionException('La clé publique X-Wing doit faire '.Kem::PUBLIC_KEY_BYTES.' octets.');
        }

        return self::PREFIX.base64_encode($publicKey);
    }

    public static function decode(string $encoded): string
    {
        if (! str_starts_with($encoded, self::PREFIX)) {
            throw new EncryptionException('Clé publique inattendue : le préfixe '.self::PREFIX.' manque.');
        }

        $publicKey = base64_decode(substr($encoded, strlen(self::PREFIX)), true);

        if ($publicKey === false || strlen($publicKey) !== Kem::PUBLIC_KEY_BYTES) {
            throw new EncryptionException('Clé publique illisible : '.Kem::PUBLIC_KEY_BYTES.' octets en base64 attendus.');
        }

        return $publicKey;
    }
}
