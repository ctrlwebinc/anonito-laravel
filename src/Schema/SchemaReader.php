<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Schema;

use Illuminate\Database\Connection;
use Illuminate\Database\ConnectionResolverInterface;
use Throwable;

/**
 * Reads the structure of the source database (tables, columns, primary key) without ever
 * reading any data. Generated columns are skipped: the database recomputes them on restore.
 */
class SchemaReader
{
    /**
     * @param  list<string>  $ignoredTables  tables never declared (`*` patterns allowed)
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
     * Row count estimate taken from the engine's statistics, without counting the rows.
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
     * `pg_class.reltuples` of the current schema; -1 as long as the table has never been
     * analyzed (PostgreSQL 14+), in which case no estimate is given.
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
            // Explicit aliases: MySQL 8 returns information_schema columns in uppercase
            // (TABLE_NAME), which pluck('table_name') would not find.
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
