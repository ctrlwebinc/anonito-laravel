<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Restore;

use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;

/**
 * Empties tables of the local database, then has them filled, with foreign keys suspended.
 *
 * MySQL, MariaDB and SQLite can suspend foreign keys for the duration of the operation.
 * PostgreSQL only defers deferrable constraints, and Laravel's `TRUNCATE … CASCADE` would
 * empty other tables. On PostgreSQL, everything therefore happens in a single transaction:
 *
 * - the foreign keys that touch these tables become deferrable while they are filled, and
 *   are only checked at the end: the order of tables and rows no longer matters, including
 *   for a foreign key to the same table;
 * - `GENERATED ALWAYS` identity columns accept the snapshot's IDs;
 * - the tables are emptied without cascading;
 * - sequences restart after the highest restored ID.
 *
 * If the result violates a local foreign key (a partial restore with --tables, for
 * example), the transaction is rolled back and the local database is left untouched.
 */
final class TableReplacer
{
    public function __construct(
        private readonly Connection $connection,
    ) {}

    /**
     * @param  list<string>  $tables
     * @param  callable(): void  $fill  fills the tables once they are emptied
     */
    public function replace(array $tables, callable $fill): void
    {
        if ($tables === []) {
            $fill();

            return;
        }

        if ($this->connection->getDriverName() === 'pgsql') {
            $this->connection->transaction(fn () => $this->replaceOnPostgres($tables, $fill));

            return;
        }

        $builder = $this->connection->getSchemaBuilder();
        $builder->disableForeignKeyConstraints();

        try {
            foreach ($tables as $table) {
                $this->connection->table($table)->truncate();
            }

            $fill();
        } finally {
            $builder->enableForeignKeyConstraints();
        }
    }

    /**
     * @param  list<string>  $tables
     * @param  callable(): void  $fill
     */
    private function replaceOnPostgres(array $tables, callable $fill): void
    {
        $foreignKeys = $this->foreignKeys($tables);
        $immediate = array_values(array_filter($foreignKeys, fn (array $key): bool => ! $key['deferrable']));
        $identities = $this->alwaysIdentities($tables);

        foreach ($immediate as $key) {
            $this->alterConstraint($key['table'], $key['name'], 'deferrable initially deferred');
        }

        foreach ($identities as $identity) {
            $this->alterIdentity($identity['table'], $identity['column'], 'by default');
        }

        $this->connection->statement('set constraints all deferred');
        $this->emptyTables($tables, $foreignKeys);

        $fill();

        try {
            $this->connection->statement('set constraints all immediate');
        } catch (QueryException $exception) {
            throw new RestoreFailure(
                'The result would violate a foreign key of the local database; nothing was changed. '
                .'Does a partial restore (--tables) leave orphaned rows? '
                .'Details: '.($exception->errorInfo[2] ?? $exception->getMessage()),
                previous: $exception,
            );
        }

        foreach ($immediate as $key) {
            $this->alterConstraint($key['table'], $key['name'], 'not deferrable');
        }

        foreach ($identities as $identity) {
            $this->alterIdentity($identity['table'], $identity['column'], 'always');
        }

        $this->resetSequences($tables);
    }

    /**
     * A single `TRUNCATE` for all the tables, without cascading. If another local table
     * references them, PostgreSQL would refuse the `TRUNCATE`: the rows are deleted instead,
     * and the final check tells whether the new snapshot still satisfies those references.
     *
     * @param  list<string>  $tables
     * @param  list<array{name: string, table: string, referenced: string, deferrable: bool}>  $foreignKeys
     */
    private function emptyTables(array $tables, array $foreignKeys): void
    {
        $referencedFromOutside = array_filter(
            $foreignKeys,
            fn (array $key): bool => in_array($key['referenced'], $tables, true) && ! in_array($key['table'], $tables, true),
        );

        if ($referencedFromOutside === []) {
            $grammar = $this->connection->getQueryGrammar();
            $this->connection->statement('truncate '.implode(', ', array_map($grammar->wrapTable(...), $tables)));

            return;
        }

        foreach ($tables as $table) {
            $this->connection->table($table)->delete();
        }
    }

    /**
     * Foreign keys of the current schema that start from or point to these tables.
     *
     * @param  list<string>  $tables
     * @return list<array{name: string, table: string, referenced: string, deferrable: bool}>
     */
    private function foreignKeys(array $tables): array
    {
        return $this->connection->table('pg_catalog.pg_constraint as con')
            ->join('pg_catalog.pg_class as child', 'child.oid', '=', 'con.conrelid')
            ->join('pg_catalog.pg_namespace as ns', 'ns.oid', '=', 'child.relnamespace')
            ->join('pg_catalog.pg_class as parent', 'parent.oid', '=', 'con.confrelid')
            ->where('con.contype', 'f')
            ->whereRaw('ns.nspname = current_schema()')
            ->where(fn (Builder $query): Builder => $query->whereIn('child.relname', $tables)->orWhereIn('parent.relname', $tables))
            ->get(['con.conname as name', 'child.relname as table', 'parent.relname as referenced', 'con.condeferrable as deferrable'])
            ->map(fn (object $row): array => [
                'name' => (string) $row->name,
                'table' => (string) $row->table,
                'referenced' => (string) $row->referenced,
                'deferrable' => (bool) $row->deferrable,
            ])
            ->values()
            ->all();
    }

    /**
     * `GENERATED ALWAYS AS IDENTITY` columns of these tables.
     *
     * @param  list<string>  $tables
     * @return list<array{table: string, column: string}>
     */
    private function alwaysIdentities(array $tables): array
    {
        return $this->columnsOf($tables)
            ->where('a.attidentity', 'a')
            ->get(['c.relname as table', 'a.attname as column'])
            ->map(fn (object $row): array => ['table' => (string) $row->table, 'column' => (string) $row->column])
            ->values()
            ->all();
    }

    /**
     * Restarts each sequence (serial or identity) after the highest restored ID: the
     * snapshot's IDs are inserted as is, and the next local insert would otherwise collide
     * with them.
     *
     * @param  list<string>  $tables
     */
    private function resetSequences(array $tables): void
    {
        $sequences = $this->columnsOf($tables)
            ->selectRaw('c.relname as "table", a.attname as "column", pg_get_serial_sequence(format(\'%I.%I\', ns.nspname, c.relname), a.attname) as "sequence"')
            ->whereRaw('pg_get_serial_sequence(format(\'%I.%I\', ns.nspname, c.relname), a.attname) is not null')
            ->get();

        foreach ($sequences as $row) {
            $max = $this->connection->table((string) $row->table)->max((string) $row->column);

            $this->connection->select('select setval(?::regclass, ?, ?)', [
                (string) $row->sequence,
                $max === null ? 1 : (int) $max,
                $max !== null,
            ]);
        }
    }

    /**
     * @param  list<string>  $tables
     */
    private function columnsOf(array $tables): Builder
    {
        return $this->connection->table('pg_catalog.pg_attribute as a')
            ->join('pg_catalog.pg_class as c', 'c.oid', '=', 'a.attrelid')
            ->join('pg_catalog.pg_namespace as ns', 'ns.oid', '=', 'c.relnamespace')
            ->whereRaw('ns.nspname = current_schema()')
            ->whereIn('c.relname', $tables)
            ->where('a.attnum', '>', 0)
            ->where('a.attisdropped', false);
    }

    private function alterConstraint(string $table, string $constraint, string $mode): void
    {
        $grammar = $this->connection->getQueryGrammar();

        $this->connection->statement(sprintf(
            'alter table %s alter constraint %s %s',
            $grammar->wrapTable($table),
            $grammar->wrap($constraint),
            $mode,
        ));
    }

    private function alterIdentity(string $table, string $column, string $mode): void
    {
        $grammar = $this->connection->getQueryGrammar();

        $this->connection->statement(sprintf(
            'alter table %s alter column %s set generated %s',
            $grammar->wrapTable($table),
            $grammar->wrap($column),
            $mode,
        ));
    }
}
