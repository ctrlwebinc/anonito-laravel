<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Snapshot;

/**
 * Chunk ready for upload: addressed by the SHA-256 hash of its bytes (compressed, then
 * encrypted end-to-end).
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
