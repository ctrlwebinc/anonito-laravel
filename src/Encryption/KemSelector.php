<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Choice of the X-Wing implementation (`anonito.encryption.kem`, `ANONITO_KEM`).
 *
 * - `auto`: native sodium if it provides X-Wing, otherwise the Rust extension if it is
 *   loaded, otherwise pure PHP;
 * - `sodium`: native sodium (PHP 8.6 and libsodium 1.0.22), error if it is missing;
 * - `extension`: the Rust extension, error if it is missing;
 * - `php`: pure PHP, even if a native implementation is available.
 */
final class KemSelector
{
    public const string AUTO = 'auto';

    public const string SODIUM = 'sodium';

    public const string EXTENSION = 'extension';

    public const string PHP = 'php';

    public static function select(string $preference): Kem
    {
        return match ($preference) {
            self::AUTO => self::best(),
            self::SODIUM => new SodiumXWing,
            self::EXTENSION => new ExtensionXWing,
            self::PHP => new PhpXWing,
            default => throw new EncryptionException(
                "Unknown X-Wing implementation \"{$preference}\": expected auto, sodium, extension or php.",
            ),
        };
    }

    private static function best(): Kem
    {
        if (SodiumXWing::isAvailable()) {
            return new SodiumXWing;
        }

        return ExtensionXWing::isAvailable() ? new ExtensionXWing : new PhpXWing;
    }
}
