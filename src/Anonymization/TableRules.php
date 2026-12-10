<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

/**
 * Rules of a table: the extracted columns (all but `exclude`), in the order served.
 */
final readonly class TableRules
{
    /**
     * @param  list<ColumnRule>  $columns
     * @param  list<string>|null  $primaryKey
     */
    public function __construct(
        public string $name,
        public array $columns,
        public ?array $primaryKey = null,
    ) {}

    /**
     * @param  array<string, mixed>  $table
     */
    public static function fromArray(array $table): self
    {
        $columns = [];

        foreach (is_array($table['columns'] ?? null) ? $table['columns'] : [] as $column) {
            if (is_array($column)) {
                /** @var array<string, mixed> $column */
                $columns[] = ColumnRule::fromArray($column);
            }
        }

        $primaryKey = is_array($table['primary_key'] ?? null) && $table['primary_key'] !== []
            ? array_values(array_map('strval', $table['primary_key']))
            : null;

        return new self((string) ($table['name'] ?? ''), $columns, $primaryKey);
    }

    /**
     * The served rules do not say whether a column accepts NULL: this is filled in from the
     * local schema (`null` strategy on a NOT NULL column).
     *
     * @param  array<string, bool>  $nullable  by column name
     */
    public function withNullability(array $nullable): self
    {
        return new self(
            $this->name,
            array_map(fn (ColumnRule $column): ColumnRule => new ColumnRule(
                $column->name,
                $column->type,
                $column->strategy,
                $column->options,
                $nullable[$column->name] ?? $column->nullable,
            ), $this->columns),
            $this->primaryKey,
        );
    }

    /**
     * @return list<ColumnRule>
     */
    public function extractedColumns(): array
    {
        return array_values(array_filter($this->columns, fn (ColumnRule $column): bool => ! $column->isExcluded()));
    }

    /**
     * A table with no extracted column is not sent at all.
     */
    public function isExtracted(): bool
    {
        return $this->extractedColumns() !== [];
    }
}
