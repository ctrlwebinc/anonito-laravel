<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

/**
 * Anonymization rules of an application, at a given version.
 */
final readonly class RuleSet
{
    /**
     * @param  array<string, TableRules>  $tables
     */
    public function __construct(
        public int $version,
        public array $tables,
    ) {}

    /**
     * @param  array{version?: int, tables?: list<array<string, mixed>>}  $payload
     */
    public static function fromArray(array $payload): self
    {
        $tables = [];

        foreach ($payload['tables'] ?? [] as $table) {
            $rules = TableRules::fromArray($table);
            $tables[$rules->name] = $rules;
        }

        return new self((int) ($payload['version'] ?? 0), $tables);
    }

    /**
     * Tables to extract (at least one column classified as something other than `exclude`).
     *
     * @return list<TableRules>
     */
    public function extractedTables(): array
    {
        return array_values(array_filter($this->tables, fn (TableRules $table): bool => $table->isExtracted()));
    }
}
