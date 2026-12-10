<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Format in which public keys are exchanged with anonito: `xwing1:` followed by the 1216
 * bytes of the key in standard base64.
 */
final class PublicKeyFormat
{
    public const string PREFIX = 'xwing1:';

    public static function encode(string $publicKey): string
    {
        if (strlen($publicKey) !== Kem::PUBLIC_KEY_BYTES) {
            throw new EncryptionException('The X-Wing public key must be '.Kem::PUBLIC_KEY_BYTES.' bytes long.');
        }

        return self::PREFIX.base64_encode($publicKey);
    }

    public static function decode(string $encoded): string
    {
        if (! str_starts_with($encoded, self::PREFIX)) {
            throw new EncryptionException('Unexpected public key: the '.self::PREFIX.' prefix is missing.');
        }

        $publicKey = base64_decode(substr($encoded, strlen(self::PREFIX)), true);

        if ($publicKey === false || strlen($publicKey) !== Kem::PUBLIC_KEY_BYTES) {
            throw new EncryptionException('Unreadable public key: expected '.Kem::PUBLIC_KEY_BYTES.' bytes in base64.');
        }

        return $publicKey;
    }
}
