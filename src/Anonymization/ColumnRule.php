<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

/**
 * Rule of a column, as served by `GET /api/v1/rules`. A strategy unknown to this version of
 * the package is treated as `exclude`: nothing leaves without a rule that is understood.
 */
final readonly class ColumnRule
{
    public const array STRATEGIES = ['keep', 'fake', 'hash', 'mask', 'null', 'fixed', 'exclude'];

    /**
     * @param  array<string, mixed>  $options
     */
    public function __construct(
        public string $name,
        public string $type,
        public string $strategy,
        public array $options = [],
        public bool $nullable = true,
    ) {}

    /**
     * @param  array<string, mixed>  $column
     */
    public static function fromArray(array $column): self
    {
        $strategy = is_string($column['strategy'] ?? null) ? $column['strategy'] : 'exclude';

        return new self(
            name: (string) ($column['name'] ?? ''),
            type: (string) ($column['type'] ?? ''),
            strategy: in_array($strategy, self::STRATEGIES, true) ? $strategy : 'exclude',
            options: is_array($column['options'] ?? null) ? $column['options'] : [],
            nullable: (bool) ($column['nullable'] ?? true),
        );
    }

    public function isExcluded(): bool
    {
        return $this->strategy === 'exclude';
    }
}
