<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Anonymization;

/**
 * Règles d'anonymisation d'une application, à une version donnée.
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
     * Tables à extraire (au moins une colonne classée autrement qu'`exclude`).
     *
     * @return list<TableRules>
     */
    public function extractedTables(): array
    {
        return array_values(array_filter($this->tables, fn (TableRules $table): bool => $table->isExtracted()));
    }
}
