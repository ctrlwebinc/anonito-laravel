<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Snapshot;

use Ctrlweb\Anonito\Anonymization\Anonymizer;
use Ctrlweb\Anonito\Anonymization\ColumnRule;
use Ctrlweb\Anonito\Anonymization\Pseudonymizer;
use Ctrlweb\Anonito\Anonymization\TableRules;
use Ctrlweb\Anonito\Encryption\ChunkCipher;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Pdo\Mysql;

/**
 * Lit une table de la source dans l'ordre de sa clé primaire, anonymise chaque ligne en
 * mémoire et la range dans des blocs. Les frontières des blocs sont définies par le
 * contenu : passé `minBytes`, on coupe après la première ligne dont l'empreinte HMAC de la
 * clé remplit la condition, si bien qu'une insertion au milieu de la table ne change que
 * son bloc. Une table sans clé primaire est découpée selon la taille seulement.
 */
final class TableExtractor
{
    public function __construct(
        private readonly Connection $connection,
        private readonly Anonymizer $anonymizer,
        private readonly Pseudonymizer $pseudonymizer,
        private readonly ChunkStore $store,
        private readonly int $minBytes = 3 * 1024 * 1024,
        private readonly int $maxBytes = 16 * 1024 * 1024,
        private readonly int $boundaryMask = 63,
        private readonly int $batchSize = 1000,
        private readonly ?ChunkCipher $cipher = null,
    ) {}

    /**
     * @param  (callable(int $rows): void)|null  $onProgress
     * @return array{chunks: list<Chunk>, rows: int}
     */
    public function extract(TableRules $table, ?callable $onProgress = null): array
    {
        $columns = $table->extractedColumns();
        $primaryKey = $table->primaryKey ?? [];
        $selected = array_values(array_unique([...$primaryKey, ...array_map(fn (ColumnRule $column): string => $column->name, $columns)]));

        $chunks = [];
        $buffer = '';
        $bufferRows = 0;
        $total = 0;

        foreach ($this->rows($table->name, $selected, $primaryKey) as $row) {
            $buffer .= ChunkCodec::encodeRow($this->anonymizer->row($columns, $row));
            $bufferRows++;
            $total++;

            if (strlen($buffer) >= $this->maxBytes || (strlen($buffer) >= $this->minBytes && $this->isBoundary($table->name, $primaryKey, $row))) {
                $chunks[] = $this->seal($buffer, $bufferRows);
                $buffer = '';
                $bufferRows = 0;
            }

            if ($onProgress !== null && $total % 10000 === 0) {
                $onProgress($total);
            }
        }

        if ($bufferRows > 0) {
            $chunks[] = $this->seal($buffer, $bufferRows);
        }

        return ['chunks' => $chunks, 'rows' => $total];
    }

    /**
     * Compresse le tampon, le chiffre en bout en bout s'il le faut, et range le bloc dans le
     * magasin local.
     */
    private function seal(string $buffer, int $rows): Chunk
    {
        $bytes = ChunkCodec::compress($buffer);

        if ($this->cipher !== null) {
            $bytes = $this->cipher->encrypt($bytes);
        }

        return new Chunk($this->store->put($bytes), strlen($bytes), $rows);
    }

    /**
     * @param  list<string>  $primaryKey
     * @param  array<string, mixed>  $row
     */
    private function isBoundary(string $table, array $primaryKey, array $row): bool
    {
        if ($primaryKey === []) {
            return false;
        }

        $key = implode("\0", array_map(fn (string $column): string => (string) $row[$column], $primaryKey));

        return (ord($this->pseudonymizer->digest('chunk:'.$table, $key)[0]) & $this->boundaryMask) === 0;
    }

    /**
     * PDO pgsql lit les colonnes `bytea` comme des flux : on en lit les octets, pour que
     * l'anonymisation et l'encodage des blocs voient la valeur.
     *
     * @param  array<string, mixed>  $row
     * @return array<string, mixed>
     */
    private function readable(array $row): array
    {
        foreach ($row as $column => $value) {
            if (is_resource($value)) {
                $row[$column] = (string) stream_get_contents($value);
            }
        }

        return $row;
    }

    /**
     * Lit en un seul passage une table sans clé primaire, sans jamais la charger en entier en
     * mémoire : PDO garde par défaut tout le résultat côté client, même avec `cursor()`.
     * Aucune autre requête ne passe sur la connexion pendant la lecture d'une table.
     *
     * @param  list<string>  $columns
     * @return \Generator<int, array<string, mixed>>
     */
    private function stream(string $table, array $columns): \Generator
    {
        $query = $this->connection->table($table)->select($columns);

        $driver = $this->connection->getDriverName();

        if ($driver === 'pgsql') {
            yield from $this->postgresCursor($query);
        } elseif ($driver === 'mysql' || $driver === 'mariadb') {
            yield from $this->unbufferedCursor($query);
        } else {
            yield from $this->plainCursor($query);
        }
    }

    /**
     * Curseur côté serveur : PostgreSQL envoie les lignes par lots de `batchSize`. Un curseur
     * ne vit que dans une transaction (en lecture seule, annulée à la fin).
     *
     * @return \Generator<int, array<string, mixed>>
     */
    private function postgresCursor(Builder $query): \Generator
    {
        $cursor = 'anonito_rows_'.bin2hex(random_bytes(4));
        $this->connection->beginTransaction();

        try {
            $this->connection->statement('declare '.$cursor.' no scroll cursor for '.$query->toSql(), $query->getBindings());

            do {
                $batch = $this->connection->select(sprintf('fetch forward %d from %s', $this->batchSize, $cursor));

                foreach ($batch as $row) {
                    yield $this->readable((array) $row);
                }
            } while (count($batch) === $this->batchSize);
        } finally {
            $this->connection->rollBack();
        }
    }

    /**
     * Requête sans tampon : MySQL et MariaDB envoient les lignes au fil de la lecture. Le
     * mode tampon est rétabli ensuite, même si la lecture s'arrête en route.
     *
     * @return \Generator<int, array<string, mixed>>
     */
    private function unbufferedCursor(Builder $query): \Generator
    {
        $pdo = $this->connection->getReadPdo();
        $attribute = class_exists(Mysql::class) ? Mysql::ATTR_USE_BUFFERED_QUERY : \PDO::MYSQL_ATTR_USE_BUFFERED_QUERY;
        $pdo->setAttribute($attribute, false);

        try {
            yield from $this->plainCursor($query);
        } finally {
            $pdo->setAttribute($attribute, true);
        }
    }

    /**
     * @return \Generator<int, array<string, mixed>>
     */
    private function plainCursor(Builder $query): \Generator
    {
        foreach ($query->cursor() as $row) {
            yield $this->readable((array) $row);
        }
    }

    /**
     * Pagination par clé (jamais d'OFFSET) ; lecture en flux sans clé primaire.
     *
     * @param  list<string>  $columns
     * @param  list<string>  $primaryKey
     * @return \Generator<int, array<string, mixed>>
     */
    private function rows(string $table, array $columns, array $primaryKey): \Generator
    {
        if ($primaryKey === []) {
            yield from $this->stream($table, $columns);

            return;
        }

        $last = null;

        while (true) {
            $query = $this->connection->table($table)->select($columns);

            if ($last !== null) {
                count($primaryKey) === 1
                    ? $query->where($primaryKey[0], '>', $last[0])
                    : $query->whereRowValues($primaryKey, '>', $last);
            }

            foreach ($primaryKey as $column) {
                $query->orderBy($column);
            }

            $batch = $query->limit($this->batchSize)->get();

            foreach ($batch as $row) {
                yield $this->readable((array) $row);
            }

            if ($batch->count() < $this->batchSize) {
                return;
            }

            $lastRow = (array) $batch->last();
            $last = array_map(fn (string $column): mixed => $lastRow[$column], $primaryKey);
        }
    }
}
