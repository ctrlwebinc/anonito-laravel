<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Restore;

use Ctrlweb\Anonito\Anonymization\NeutralValue;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Snapshot\ChunkCodec;
use Ctrlweb\Anonito\Snapshot\ChunkStore;
use Illuminate\Database\Connection;

/**
 * Restaure une version anonymisée dans la base locale (poste ou serveur de test) : ne
 * télécharge que les blocs absents du cache, vérifie l'empreinte SHA-256 de chacun, puis
 * vide et remplit chaque table de la version, contraintes de clés étrangères suspendues.
 * Les tables locales absentes de la version ne sont pas touchées.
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
     * @param  array<string, mixed>  $snapshot  version avec son manifeste (`GET snapshots/{id}`)
     * @param  list<string>  $onlyTables  sous-ensemble à restaurer (vide : toutes)
     * @param  callable(string $message): void  $output
     * @return array{tables: list<string>, rows: int}
     */
    public function restore(array $snapshot, array $onlyTables, callable $output): array
    {
        if (($snapshot['format'] ?? null) !== ChunkCodec::FORMAT) {
            throw new RestoreFailure('Format de version non pris en charge ('.json_encode($snapshot['format'] ?? null).') : mettez à jour ctrlwebinc/anonito.');
        }

        if (($snapshot['encryption'] ?? null) === 'end_to_end' || ($snapshot['wrapped_key'] ?? null) !== null) {
            throw new RestoreFailure('Cette version est chiffrée de bout en bout : pas encore prise en charge par cette version du package.');
        }

        $tables = $this->selectTables($snapshot, $onlyTables);
        $this->download((int) $snapshot['id'], $tables, $output);

        $builder = $this->connection->getSchemaBuilder();
        $restored = [];
        $total = 0;

        $builder->disableForeignKeyConstraints();

        try {
            foreach ($tables as $table) {
                if (! $builder->hasTable($table['name'])) {
                    $output(sprintf('%s : absente de la base locale (migrations à jour ?), ignorée.', $table['name']));

                    continue;
                }

                $rows = $this->restoreTable($table, $output);
                $restored[] = $table['name'];
                $total += $rows;
                $output(sprintf('%s : %d ligne(s).', $table['name'], $rows));
            }
        } finally {
            $builder->enableForeignKeyConstraints();
        }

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
            throw new RestoreFailure('Table(s) absente(s) de cette version : '.implode(', ', $unknown).'.');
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
        $output(sprintf('%d bloc(s) dans la version, %d à télécharger.', count($hashes), count($missing)));

        foreach (array_chunk($missing, self::URL_BATCH) as $batch) {
            $response = $this->client->chunkUrls($snapshotId, $batch);

            if ($response['unknown'] !== []) {
                throw new RestoreFailure(count($response['unknown']).' bloc(s) introuvable(s) chez anonito : la version a peut-être été supprimée.');
            }

            foreach ($response['urls'] as $hash => $url) {
                $bytes = $this->client->downloadChunk($url);

                if (! hash_equals($hash, hash('sha256', $bytes))) {
                    throw new RestoreFailure('Bloc corrompu (empreinte SHA-256 différente) : '.$hash);
                }

                $this->cache->put($bytes);
            }
        }
    }

    /**
     * @param  array{name: string, columns: list<string>, chunks: list<array{hash: string}>}  $table
     * @param  callable(string $message): void  $output
     */
    private function restoreTable(array $table, callable $output): int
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
            $output(sprintf('%s : colonne(s) absente(s) en local, ignorée(s) : %s.', $table['name'], implode(', ', $dropped)));
        }

        $positions = array_flip($table['columns']);
        $fillers = [];

        foreach ($local as $name => $column) {
            if (! in_array($name, $table['columns'], true) && ! $column['nullable'] && $column['default'] === null && ! $column['auto_increment']) {
                $fillers[$name] = NeutralValue::for($column['type']);
            }
        }

        $this->connection->table($table['name'])->truncate();

        $rows = 0;
        $batch = [];

        foreach ($table['chunks'] as $chunk) {
            foreach (ChunkCodec::decode($this->cache->get($chunk['hash'])) as $values) {
                $row = $fillers;

                foreach ($kept as $name) {
                    $row[$name] = $values[$positions[$name]] ?? null;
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
