<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

/**
 * Règles d'une table : les colonnes extraites (toutes sauf `exclude`), dans l'ordre servi.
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
     * Les règles servies n'indiquent pas si une colonne accepte NULL : on le complète avec le
     * schéma local (stratégie `null` sur une colonne NOT NULL).
     *
     * @param  array<string, bool>  $nullable  par nom de colonne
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
     * Une table dont aucune colonne n'est extraite n'est pas envoyée du tout.
     */
    public function isExtracted(): bool
    {
        return $this->extractedColumns() !== [];
    }
}
