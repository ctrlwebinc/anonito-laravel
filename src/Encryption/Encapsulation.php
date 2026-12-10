<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Result of an encapsulation: the shared secret stays with the sender, the ciphertext
 * (1120 bytes) travels with the wrapped key.
 */
final readonly class Encapsulation
{
    public function __construct(
        #[\SensitiveParameter]
        public string $sharedSecret,
        public string $ciphertext,
    ) {}
}
