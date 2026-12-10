<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Restore;

use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;

/**
 * Vide des tables de la base locale puis les fait remplir, clés étrangères suspendues.
 *
 * MySQL, MariaDB et SQLite savent suspendre les clés étrangères le temps de l'opération.
 * PostgreSQL ne suspend que les contraintes reportables, et le `TRUNCATE … CASCADE` de
 * Laravel viderait d'autres tables. Sous PostgreSQL, tout se passe donc dans une seule
 * transaction :
 *
 * - les clés étrangères qui touchent ces tables deviennent reportables le temps du
 *   remplissage, et ne sont vérifiées qu'à la fin : l'ordre des tables et des lignes ne
 *   compte plus, une clé étrangère vers la même table comprise ;
 * - les colonnes d'identité `GENERATED ALWAYS` acceptent les identifiants de la version ;
 * - les tables sont vidées sans cascade ;
 * - les séquences repartent après le plus grand identifiant restauré.
 *
 * Si le résultat viole une clé étrangère locale (restauration partielle avec --tables, par
 * exemple), la transaction est annulée et la base locale reste intacte.
 */
final class TableReplacer
{
    public function __construct(
        private readonly Connection $connection,
    ) {}

    /**
     * @param  list<string>  $tables
     * @param  callable(): void  $fill  remplit les tables, une fois vidées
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
                'Le résultat violerait une clé étrangère de la base locale ; rien n\'a été modifié. '
                .'Une restauration partielle (--tables) laisse-t-elle des lignes orphelines ? '
                .'Détail : '.($exception->errorInfo[2] ?? $exception->getMessage()),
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
     * Un seul `TRUNCATE` pour toutes les tables, sans cascade. Si une autre table locale y
     * fait référence, PostgreSQL refuserait le `TRUNCATE` : on supprime alors les lignes,
     * et la vérification de fin dira si la nouvelle version les satisfait encore.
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
     * Clés étrangères du schéma courant qui partent de ces tables ou y mènent.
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
     * Colonnes `GENERATED ALWAYS AS IDENTITY` de ces tables.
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
     * Fait repartir chaque séquence (serial ou identité) après le plus grand identifiant
     * restauré : les identifiants de la version sont insérés tels quels, et la prochaine
     * création locale entrerait sinon en collision avec eux.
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
