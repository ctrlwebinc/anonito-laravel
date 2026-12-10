<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Restore;

use Ctrlweb\Anonito\Anonymization\NeutralValue;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Encryption\ChunkCipher;
use Ctrlweb\Anonito\Encryption\EncryptionException;
use Ctrlweb\Anonito\Snapshot\ChunkCodec;
use Ctrlweb\Anonito\Snapshot\ChunkStore;
use Illuminate\Database\Connection;

/**
 * Restores an anonymized snapshot into the local database (workstation or test server):
 * downloads only the chunks missing from the cache, checks the SHA-256 hash of each one,
 * then empties and fills the snapshot's tables with foreign keys suspended (see
 * TableReplacer). Local tables missing from the snapshot are left untouched.
 */
class SnapshotRestorer
{
    private const int URL_BATCH = 500;

    public function __construct(
        private readonly AnonitoClient $client,
        private readonly Connection $connection,
        private readonly ChunkStore $cache,
        private readonly int $insertBatch = 500,
    ) {}

    /**
     * @param  array<string, mixed>  $snapshot  snapshot with its manifest (`GET snapshots/{id}`)
     * @param  list<string>  $onlyTables  subset to restore (empty: all of them)
     * @param  callable(string $message): void  $output
     * @param  ChunkCipher|null  $cipher  chunk key of an end-to-end encrypted snapshot
     * @return array{tables: list<string>, rows: int}
     */
    public function restore(array $snapshot, array $onlyTables, callable $output, ?ChunkCipher $cipher = null): array
    {
        if (($snapshot['format'] ?? null) !== ChunkCodec::FORMAT) {
            throw new RestoreFailure('Unsupported snapshot format ('.json_encode($snapshot['format'] ?? null).'): update ctrlwebinc/anonito.');
        }

        if (($snapshot['encryption'] ?? null) === 'end_to_end' && ! $cipher instanceof ChunkCipher) {
            throw new RestoreFailure('This snapshot is end-to-end encrypted: this workstation\'s key is required to read it.');
        }

        $tables = $this->selectTables($snapshot, $onlyTables);
        $this->download((int) $snapshot['id'], $tables, $output);

        if ($cipher instanceof ChunkCipher) {
            $this->assertReadable($tables, $cipher);
        }

        $builder = $this->connection->getSchemaBuilder();
        $present = [];

        foreach ($tables as $table) {
            if ($builder->hasTable($table['name'])) {
                $present[] = $table;
            } else {
                $output(sprintf('%s: missing from the local database (migrations up to date?), skipped.', $table['name']));
            }
        }

        $restored = array_column($present, 'name');
        $total = 0;

        (new TableReplacer($this->connection))->replace($restored, function () use ($present, $output, $cipher, &$total): void {
            foreach ($present as $table) {
                $rows = $this->restoreTable($table, $output, $cipher);
                $total += $rows;
                $output(sprintf('%s: %d row(s).', $table['name'], $rows));
            }
        });

        return ['tables' => $restored, 'rows' => $total];
    }

    /**
     * @param  array<string, mixed>  $snapshot
     * @param  list<string>  $onlyTables
     * @return list<array{name: string, columns: list<string>, chunks: list<array{hash: string}>}>
     */
    private function selectTables(array $snapshot, array $onlyTables): array
    {
        /** @var list<array{name: string, columns: list<string>, chunks: list<array{hash: string}>}> $tables */
        $tables = is_array($snapshot['tables'] ?? null) ? array_values($snapshot['tables']) : [];

        if ($onlyTables === []) {
            return $tables;
        }

        $unknown = array_diff($onlyTables, array_column($tables, 'name'));

        if ($unknown !== []) {
            throw new RestoreFailure('Table(s) missing from this snapshot: '.implode(', ', $unknown).'.');
        }

        return array_values(array_filter($tables, fn (array $table): bool => in_array($table['name'], $onlyTables, true)));
    }

    /**
     * @param  list<array{name: string, columns: list<string>, chunks: list<array{hash: string}>}>  $tables
     * @param  callable(string $message): void  $output
     */
    private function download(int $snapshotId, array $tables, callable $output): void
    {
        $hashes = [];

        foreach ($tables as $table) {
            foreach ($table['chunks'] as $chunk) {
                $hashes[$chunk['hash']] = true;
            }
        }

        $missing = array_values(array_filter(array_keys($hashes), fn (string $hash): bool => ! $this->cache->has($hash)));
        $output(sprintf('%d chunk(s) in the snapshot, %d to download.', count($hashes), count($missing)));

        foreach (array_chunk($missing, self::URL_BATCH) as $batch) {
            $response = $this->client->chunkUrls($snapshotId, $batch);

            if ($response['unknown'] !== []) {
                throw new RestoreFailure(count($response['unknown']).' chunk(s) not found on anonito: the snapshot may have been deleted.');
            }

            foreach ($response['urls'] as $hash => $url) {
                $bytes = $this->client->downloadChunk($url);

                if (! hash_equals($hash, hash('sha256', $bytes))) {
                    throw new RestoreFailure('Corrupted chunk (SHA-256 hash mismatch): '.$hash);
                }

                $this->cache->put($bytes);
            }
        }
    }

    /**
     * Decrypts the first chunk before emptying any table: a wrong key leaves the local
     * database untouched.
     *
     * @param  list<array{name: string, columns: list<string>, chunks: list<array{hash: string}>}>  $tables
     */
    private function assertReadable(array $tables, ChunkCipher $cipher): void
    {
        foreach ($tables as $table) {
            foreach ($table['chunks'] as $chunk) {
                $this->open($chunk['hash'], $cipher);

                return;
            }
        }
    }

    /**
     * Compressed bytes of a cached chunk, decrypted if needed. The cache keeps chunks as
     * received: end-to-end encrypted.
     */
    private function open(string $hash, ?ChunkCipher $cipher): string
    {
        $bytes = $this->cache->get($hash);

        if (! $cipher instanceof ChunkCipher) {
            if (ChunkCipher::isEncrypted($bytes)) {
                throw new RestoreFailure('End-to-end encrypted chunk in a snapshot that does not declare it: '.$hash);
            }

            return $bytes;
        }

        try {
            return $cipher->decrypt($bytes);
        } catch (EncryptionException $exception) {
            throw new RestoreFailure($exception->getMessage().' ('.$hash.')', previous: $exception);
        }
    }

    /**
     * @param  array{name: string, columns: list<string>, chunks: list<array{hash: string}>}  $table
     * @param  callable(string $message): void  $output
     */
    private function restoreTable(array $table, callable $output, ?ChunkCipher $cipher): int
    {
        $local = [];

        foreach ($this->connection->getSchemaBuilder()->getColumns($table['name']) as $column) {
            if (empty($column['generation'])) {
                $local[$column['name']] = $column;
            }
        }

        $kept = array_values(array_filter($table['columns'], fn (string $name): bool => isset($local[$name])));
        $dropped = array_diff($table['columns'], $kept);

        if ($dropped !== []) {
            $output(sprintf('%s: column(s) missing locally, skipped: %s.', $table['name'], implode(', ', $dropped)));
        }

        $positions = array_flip($table['columns']);
        $fillers = [];

        foreach ($local as $name => $column) {
            if (! in_array($name, $table['columns'], true) && ! $column['nullable'] && $column['default'] === null && ! $column['auto_increment']) {
                $fillers[$name] = NeutralValue::for($column['type']);
            }
        }

        // PostgreSQL rejects raw bytes in a text parameter: a bytea column receives its
        // hexadecimal form (\x…), which it accepts as input.
        $binary = $this->connection->getDriverName() === 'pgsql'
            ? array_keys(array_filter($local, fn (array $column): bool => $column['type'] === 'bytea'))
            : [];

        $rows = 0;
        $batch = [];

        foreach ($table['chunks'] as $chunk) {
            foreach (ChunkCodec::decode($this->open($chunk['hash'], $cipher)) as $values) {
                $row = $fillers;

                foreach ($kept as $name) {
                    $row[$name] = $values[$positions[$name]] ?? null;
                }

                foreach ($binary as $name) {
                    if (is_string($row[$name] ?? null)) {
                        $row[$name] = '\x'.bin2hex($row[$name]);
                    }
                }

                $batch[] = $row;
                $rows++;

                if (count($batch) >= $this->insertBatch) {
                    $this->connection->table($table['name'])->insert($batch);
                    $batch = [];
                }
            }
        }

        if ($batch !== []) {
            $this->connection->table($table['name'])->insert($batch);
        }

        return $rows;
    }
}
