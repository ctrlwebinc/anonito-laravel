<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Résultat d'une encapsulation : le secret partagé reste chez l'expéditeur, le chiffré
 * (1120 octets) part avec la clé enveloppée.
 */
final readonly class Encapsulation
{
    public function __construct(
        #[\SensitiveParameter]
        public string $sharedSecret,
        public string $ciphertext,
    ) {}
}
