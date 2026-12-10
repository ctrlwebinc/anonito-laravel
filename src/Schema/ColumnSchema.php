<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Schema;

final readonly class ColumnSchema
{
    public function __construct(
        public string $name,
        public string $type,
        public bool $nullable,
    ) {}

    /**
     * @return array{name: string, type: string, nullable: bool}
     */
    public function toArray(): array
    {
        return ['name' => $this->name, 'type' => $this->type, 'nullable' => $this->nullable];
    }
}
