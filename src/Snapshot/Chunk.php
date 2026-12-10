<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Snapshot;

/**
 * Bloc prêt à l'envoi : adressé par l'empreinte SHA-256 de ses octets (compressés, puis
 * chiffrés en bout en bout).
 */
final readonly class Chunk
{
    public function __construct(
        public string $hash,
        public int $size,
        public int $rows,
    ) {}

    /**
     * @return array{hash: string, size: int, rows: int}
     */
    public function toArray(): array
    {
        return ['hash' => $this->hash, 'size' => $this->size, 'rows' => $this->rows];
    }
}
