<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Schema\SchemaReader;
use Ctrlweb\Anonito\Schema\TableSchema;
use Illuminate\Console\Command;

/**
 * Déclare à anonito la structure de la base source (noms et types, jamais de données),
 * pour que le propriétaire classe les colonnes. Une colonne non classée reste exclue.
 */
class SchemaCommand extends Command
{
    protected $signature = 'anonito:schema {--dry-run : Afficher la structure sans l\'envoyer}';

    protected $description = 'Déclare à anonito la structure de la base source (sans aucune donnée)';

    public function handle(SchemaReader $reader, AnonitoClient $client): int
    {
        $tables = $reader->tables();

        if ($this->option('dry-run')) {
            $this->table(
                ['Table', 'Clé primaire', 'Colonnes', 'Lignes (estimation)'],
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
            'Schéma déclaré : %d table(s), %d colonne(s).',
            (int) ($diff['tables'] ?? count($tables)),
            (int) ($diff['columns'] ?? 0),
        ));

        foreach ([
            'added_tables' => 'Tables nouvelles',
            'missing_tables' => 'Tables disparues',
            'added_columns' => 'Colonnes nouvelles',
            'missing_columns' => 'Colonnes disparues',
            'changed_columns' => 'Colonnes modifiées',
        ] as $key => $label) {
            $items = is_array($diff[$key] ?? null) ? $diff[$key] : [];

            if ($items !== []) {
                $this->components->twoColumnDetail($label, (string) count($items));
            }
        }

        if (! empty($diff['added_tables']) || ! empty($diff['added_columns'])) {
            $this->components->warn('Les nouvelles colonnes restent exclues tant qu\'elles ne sont pas classées dans anonito.');
        }

        return self::SUCCESS;
    }
}
