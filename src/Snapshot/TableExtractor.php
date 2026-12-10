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
 * Reads a source table in primary key order, anonymizes each row in memory and packs it
 * into chunks. Chunk boundaries are content-defined: past `minBytes`, the chunk is cut after
 * the first row whose key HMAC meets the condition, so an insertion in the middle of the
 * table only changes its own chunk. A table without a primary key is split by size only.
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
     * Compresses the buffer, encrypts it end-to-end if needed, and stores the chunk in the
     * local store.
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
     * PDO pgsql reads `bytea` columns as streams: their bytes are read so that anonymization
     * and chunk encoding see the value.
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
     * Reads a table without a primary key in a single pass, without ever loading it whole
     * into memory: by default PDO keeps the full result client-side, even with `cursor()`.
     * No other query runs on the connection while a table is being read.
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
     * Server-side cursor: PostgreSQL sends rows in batches of `batchSize`. A cursor only lives
     * inside a transaction (read-only, rolled back at the end).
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
     * Unbuffered query: MySQL and MariaDB send rows as they are read. Buffered mode is
     * restored afterwards, even if reading stops halfway.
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
     * Keyset pagination (never OFFSET); streamed read without a primary key.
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
