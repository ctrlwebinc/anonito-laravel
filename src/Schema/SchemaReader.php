<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Schema;

use Illuminate\Database\Connection;
use Illuminate\Database\ConnectionResolverInterface;
use Throwable;

/**
 * Lit la structure de la base source (tables, colonnes, clé primaire), sans jamais lire une
 * donnée. Les colonnes générées sont ignorées : la base les recalcule à la restauration.
 */
class SchemaReader
{
    /**
     * @param  list<string>  $ignoredTables  tables jamais déclarées (motifs `*` permis)
     */
    public function __construct(
        private readonly ConnectionResolverInterface $connections,
        private readonly ?string $connectionName = null,
        private readonly array $ignoredTables = [],
    ) {}

    public function connection(): Connection
    {
        /** @var Connection */
        return $this->connections->connection($this->connectionName);
    }

    /**
     * @return list<TableSchema>
     */
    public function tables(): array
    {
        $connection = $this->connection();
        $builder = $connection->getSchemaBuilder();
        $defaultSchema = $this->defaultSchema($connection);
        $estimates = $this->rowEstimates($connection);

        $tables = [];

        foreach ($builder->getTables() as $table) {
            $schema = $table['schema'] ?? null;

            if (($schema !== null && $defaultSchema !== null && $schema !== $defaultSchema) || $this->isIgnored($table['name'])) {
                continue;
            }

            $columns = [];

            foreach ($builder->getColumns($table['name']) as $column) {
                if (! empty($column['generation'])) {
                    continue;
                }

                $columns[] = new ColumnSchema(
                    name: $column['name'],
                    type: $column['type'],
                    nullable: (bool) $column['nullable'],
                );
            }

            if ($columns === []) {
                continue;
            }

            $primaryKey = null;

            foreach ($builder->getIndexes($table['name']) as $index) {
                if ($index['primary']) {
                    $primaryKey = $index['columns'];
                }
            }

            $tables[] = new TableSchema(
                name: $table['name'],
                columns: $columns,
                primaryKey: $primaryKey,
                rowEstimate: $estimates[$table['name']] ?? null,
            );
        }

        usort($tables, fn (TableSchema $a, TableSchema $b): int => strcmp($a->name, $b->name));

        return $tables;
    }

    public function isIgnored(string $table): bool
    {
        foreach ($this->ignoredTables as $pattern) {
            if (fnmatch($pattern, $table)) {
                return true;
            }
        }

        return false;
    }

    private function defaultSchema(Connection $connection): ?string
    {
        return match ($connection->getDriverName()) {
            'mysql', 'mariadb' => $connection->getDatabaseName(),
            'sqlite' => 'main',
            'pgsql' => (string) $connection->scalar('select current_schema()'),
            default => null,
        };
    }

    /**
     * Estimation du nombre de lignes tirée des statistiques du moteur, sans compter les
     * lignes.
     *
     * @return array<string, int>
     */
    private function rowEstimates(Connection $connection): array
    {
        return match ($connection->getDriverName()) {
            'mysql', 'mariadb' => $this->mysqlRowEstimates($connection),
            'pgsql' => $this->postgresRowEstimates($connection),
            default => [],
        };
    }

    /**
     * `pg_class.reltuples` du schéma courant ; -1 tant que la table n'a jamais été analysée
     * (PostgreSQL 14+), auquel cas on ne donne pas d'estimation.
     *
     * @return array<string, int>
     */
    private function postgresRowEstimates(Connection $connection): array
    {
        try {
            return $connection->table('pg_catalog.pg_class as c')
                ->join('pg_catalog.pg_namespace as n', 'n.oid', '=', 'c.relnamespace')
                ->whereRaw('n.nspname = current_schema()')
                ->whereIn('c.relkind', ['r', 'p'])
                ->where('c.reltuples', '>=', 0)
                ->select(['c.relname as anonito_table', 'c.reltuples as anonito_rows'])
                ->pluck('anonito_rows', 'anonito_table')
                ->map(fn (mixed $rows): int => (int) round((float) $rows))
                ->all();
        } catch (Throwable) {
            return [];
        }
    }

    /**
     * @return array<string, int>
     */
    private function mysqlRowEstimates(Connection $connection): array
    {
        try {
            // Alias explicites : MySQL 8 renvoie les colonnes d'information_schema en
            // majuscules (TABLE_NAME), que pluck('table_name') ne trouverait pas.
            return $connection->table('information_schema.tables')
                ->where('table_schema', $connection->getDatabaseName())
                ->select(['table_name as anonito_table', 'table_rows as anonito_rows'])
                ->pluck('anonito_rows', 'anonito_table')
                ->map(fn (mixed $rows): int => (int) $rows)
                ->all();
        } catch (Throwable) {
            return [];
        }
    }
}
