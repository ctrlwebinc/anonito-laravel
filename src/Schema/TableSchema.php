<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Schema;

/**
 * Structure d'une table de la base source, telle que déclarée à anonito.
 */
final readonly class TableSchema
{
    /**
     * @param  list<ColumnSchema>  $columns
     * @param  list<string>|null  $primaryKey
     */
    public function __construct(
        public string $name,
        public array $columns,
        public ?array $primaryKey = null,
        public ?int $rowEstimate = null,
    ) {}

    /**
     * @return list<string>
     */
    public function columnNames(): array
    {
        return array_map(fn (ColumnSchema $column): string => $column->name, $this->columns);
    }

    /**
     * @return array{name: string, primary_key: list<string>|null, row_estimate: int|null, columns: list<array{name: string, type: string, nullable: bool}>}
     */
    public function toArray(): array
    {
        return [
            'name' => $this->name,
            'primary_key' => $this->primaryKey,
            'row_estimate' => $this->rowEstimate,
            'columns' => array_map(fn (ColumnSchema $column): array => $column->toArray(), $this->columns),
        ];
    }
}
