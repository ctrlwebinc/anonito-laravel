<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Schema\SchemaReader;
use Ctrlweb\Anonito\Schema\TableSchema;
use Illuminate\Console\Command;

/**
 * Declares the structure of the source database to anonito (names and types, never data),
 * so the owner can classify the columns. An unclassified column stays excluded.
 */
class SchemaCommand extends Command
{
    protected $signature = 'anonito:schema {--dry-run : Show the structure without sending it}';

    protected $description = 'Declare the structure of the source database to anonito (without any data)';

    public function handle(SchemaReader $reader, AnonitoClient $client): int
    {
        $tables = $reader->tables();

        if ($this->option('dry-run')) {
            $this->table(
                ['Table', 'Primary key', 'Columns', 'Rows (estimate)'],
                array_map(fn (TableSchema $table): array => [
                    $table->name,
                    $table->primaryKey === null ? '—' : implode(', ', $table->primaryKey),
                    count($table->columns),
                    $table->rowEstimate ?? '—',
                ], $tables),
            );

            return self::SUCCESS;
        }

        try {
            $diff = $client->declareSchema(array_map(fn (TableSchema $table): array => $table->toArray(), $tables));
        } catch (AnonitoApiException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        $this->components->info(sprintf(
            'Schema declared: %d table(s), %d column(s).',
            (int) ($diff['tables'] ?? count($tables)),
            (int) ($diff['columns'] ?? 0),
        ));

        foreach ([
            'added_tables' => 'New tables',
            'missing_tables' => 'Missing tables',
            'added_columns' => 'New columns',
            'missing_columns' => 'Missing columns',
            'changed_columns' => 'Changed columns',
        ] as $key => $label) {
            $items = is_array($diff[$key] ?? null) ? $diff[$key] : [];

            if ($items !== []) {
                $this->components->twoColumnDetail($label, (string) count($items));
            }
        }

        if (! empty($diff['added_tables']) || ! empty($diff['added_columns'])) {
            $this->components->warn('New columns stay excluded until they are classified in anonito.');
        }

        return self::SUCCESS;
    }
}
