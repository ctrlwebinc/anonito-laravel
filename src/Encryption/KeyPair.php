<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Encryption;

/**
 * Paire de clés X-Wing : la clé secrète est la graine de 32 octets, la clé publique fait
 * 1216 octets (ML-KEM-768 puis X25519).
 */
final readonly class KeyPair
{
    public function __construct(
        #[\SensitiveParameter]
        public string $secretKey,
        public string $publicKey,
    ) {}
}
