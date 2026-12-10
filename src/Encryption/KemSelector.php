<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Choix de l'implémentation X-Wing (`anonito.encryption.kem`, `ANONITO_KEM`).
 *
 * - `auto` : sodium natif s'il fournit X-Wing, sinon l'extension Rust si elle est
 *   chargée, sinon le PHP pur ;
 * - `sodium` : sodium natif (PHP 8.6 et libsodium 1.0.22), erreur s'il manque ;
 * - `extension` : l'extension Rust, erreur si elle manque ;
 * - `php` : le PHP pur, même si une implémentation native est disponible.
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
                "Implémentation X-Wing inconnue « {$preference} » : auto, sodium, extension ou php attendu.",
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
