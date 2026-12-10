<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * X-Wing key pair: the secret key is the 32-byte seed, the public key is 1216 bytes long
 * (ML-KEM-768 followed by X25519).
 */
final readonly class KeyPair
{
    public function __construct(
        #[\SensitiveParameter]
        public string $secretKey,
        public string $publicKey,
    ) {}
}
