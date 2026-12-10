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
 * Restaure une version anonymisée dans la base locale (poste ou serveur de test) : ne
 * télécharge que les blocs absents du cache, vérifie l'empreinte SHA-256 de chacun, puis
 * vide et remplit les tables de la version, clés étrangères suspendues (voir
 * TableReplacer). Les tables locales absentes de la version ne sont pas touchées.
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
     * @param  ChunkCipher|null  $cipher  clé des blocs d'une version chiffrée de bout en bout
     * @return array{tables: list<string>, rows: int}
     */
    public function restore(array $snapshot, array $onlyTables, callable $output, ?ChunkCipher $cipher = null): array
    {
        if (($snapshot['format'] ?? null) !== ChunkCodec::FORMAT) {
            throw new RestoreFailure('Format de version non pris en charge ('.json_encode($snapshot['format'] ?? null).') : mettez à jour ctrlwebinc/anonito.');
        }

        if (($snapshot['encryption'] ?? null) === 'end_to_end' && ! $cipher instanceof ChunkCipher) {
            throw new RestoreFailure('Cette version est chiffrée de bout en bout : la clé de ce poste est nécessaire pour la lire.');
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
                $output(sprintf('%s : absente de la base locale (migrations à jour ?), ignorée.', $table['name']));
            }
        }

        $restored = array_column($present, 'name');
        $total = 0;

        (new TableReplacer($this->connection))->replace($restored, function () use ($present, $output, $cipher, &$total): void {
            foreach ($present as $table) {
                $rows = $this->restoreTable($table, $output, $cipher);
                $total += $rows;
                $output(sprintf('%s : %d ligne(s).', $table['name'], $rows));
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
     * Déchiffre le premier bloc avant de vider la moindre table : une mauvaise clé laisse
     * la base locale intacte.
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
     * Octets compressés d'un bloc du cache, déchiffrés s'il le faut. Le cache garde les
     * blocs tels que reçus : chiffrés en bout en bout.
     */
    private function open(string $hash, ?ChunkCipher $cipher): string
    {
        $bytes = $this->cache->get($hash);

        if (! $cipher instanceof ChunkCipher) {
            if (ChunkCipher::isEncrypted($bytes)) {
                throw new RestoreFailure('Bloc chiffré de bout en bout dans une version qui ne l\'annonce pas : '.$hash);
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
            $output(sprintf('%s : colonne(s) absente(s) en local, ignorée(s) : %s.', $table['name'], implode(', ', $dropped)));
        }

        $positions = array_flip($table['columns']);
        $fillers = [];

        foreach ($local as $name => $column) {
            if (! in_array($name, $table['columns'], true) && ! $column['nullable'] && $column['default'] === null && ! $column['auto_increment']) {
                $fillers[$name] = NeutralValue::for($column['type']);
            }
        }

        // PostgreSQL refuse des octets bruts dans un paramètre texte : une colonne bytea reçoit
        // sa forme hexadécimale (\x…), qu'il accepte en entrée.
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
