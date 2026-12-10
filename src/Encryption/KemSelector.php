<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Choix de l'implémentation X-Wing (`anonito.encryption.kem`, `ANONITO_KEM`).
 *
 * - `auto` : l'extension Rust si elle est chargée, sinon le PHP pur ;
 * - `extension` : l'extension Rust, erreur si elle manque ;
 * - `php` : le PHP pur, même si l'extension est chargée.
 *
 * Le sodium natif (libsodium 1.0.22 et plus) s'ajoutera ici quand une version stable de
 * PHP l'exposera.
 */
final class KemSelector
{
    public const string AUTO = 'auto';

    public const string EXTENSION = 'extension';

    public const string PHP = 'php';

    public static function select(string $preference): Kem
    {
        return match ($preference) {
            self::AUTO => ExtensionXWing::isAvailable() ? new ExtensionXWing : new PhpXWing,
            self::EXTENSION => new ExtensionXWing,
            self::PHP => new PhpXWing,
            default => throw new EncryptionException(
                "Implémentation X-Wing inconnue « {$preference} » : auto, extension ou php attendu.",
            ),
        };
    }
}
