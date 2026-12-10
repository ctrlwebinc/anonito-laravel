<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Sync;

use Ctrlweb\Anonito\Anonymization\Anonymizer;
use Ctrlweb\Anonito\Anonymization\ColumnRule;
use Ctrlweb\Anonito\Anonymization\Pseudonymizer;
use Ctrlweb\Anonito\Anonymization\RuleSet;
use Ctrlweb\Anonito\Anonymization\TableRules;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Encryption\ChunkCipher;
use Ctrlweb\Anonito\Encryption\ContentKeyEpoch;
use Ctrlweb\Anonito\Encryption\KeyWrapper;
use Ctrlweb\Anonito\Encryption\PublicKeyFormat;
use Ctrlweb\Anonito\Schema\SchemaReader;
use Ctrlweb\Anonito\Schema\TableSchema;
use Ctrlweb\Anonito\Snapshot\Chunk;
use Ctrlweb\Anonito\Snapshot\ChunkCodec;
use Ctrlweb\Anonito\Snapshot\ChunkStore;
use Ctrlweb\Anonito\Snapshot\TableExtractor;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Exécute une synchronisation réclamée (source) : déclare le schéma, lit les règles,
 * extrait et anonymise chaque table en blocs, envoie le manifeste, puis seulement les blocs
 * qu'anonito n'a pas encore, et valide la version. En cas d'erreur, la synchronisation est
 * fermée en échec avec un message générique : le détail (qui peut contenir des données,
 * comme une erreur SQL) reste dans le journal de ce serveur.
 */
class SyncRunner
{
    /**
     * @param  array{min_bytes?: int, max_bytes?: int, boundary_mask?: int, batch_size?: int}  $chunking
     */
    public function __construct(
        private readonly AnonitoClient $client,
        private readonly SchemaReader $schema,
        private readonly Pseudonymizer $pseudonymizer,
        private readonly string $workDirectory,
        private readonly LoggerInterface $logger,
        private readonly KeyWrapper $keyWrapper,
        private readonly array $chunking = [],
    ) {}

    /**
     * Réclame et exécute la synchronisation en attente, s'il y en a une.
     *
     * @param  (callable(string $message): void)|null  $output
     * @return array<string, mixed>|null la synchronisation traitée, ou null s'il n'y avait rien
     */
    public function runPending(?callable $output = null): ?array
    {
        $sync = $this->client->claimSync();

        if ($sync === null) {
            return null;
        }

        $this->run((int) $sync['id'], $output ?? static function (string $message): void {});

        return $sync;
    }

    /**
     * @param  callable(string $message): void  $output
     */
    public function run(int $syncId, callable $output): void
    {
        $store = new ChunkStore($this->workDirectory.'/outgoing/'.$syncId);

        try {
            $environment = $this->client->environment();
            $application = is_array($environment['application'] ?? null) ? $environment['application'] : [];

            $encryption = ($application['snapshot_encryption'] ?? null) === 'end_to_end'
                ? $this->endToEnd($output)
                : null;

            $tables = $this->schema->tables();
            $this->client->declareSchema(array_map(fn (TableSchema $table): array => $table->toArray(), $tables));
            $this->client->reportProgress($syncId, 2, 'Schéma déclaré');

            $rules = RuleSet::fromArray($this->client->rules());
            $manifestTables = $this->extract($syncId, $rules, $tables, $store, $output, $encryption['cipher'] ?? null);

            $manifest = [
                'format' => ChunkCodec::FORMAT,
                'rules_version' => $rules->version,
                'key_id' => $this->pseudonymizer->keyId(),
                'tables' => $manifestTables,
                ...($encryption === null ? [] : ['wrapped_keys' => $encryption['wrapped_keys']]),
            ];

            $response = $this->client->sendManifest($syncId, $manifest);
            $snapshotId = (int) ($response['snapshot']['id'] ?? 0);
            $missing = $response['missing'];
            $output(sprintf('Manifeste envoyé : %d bloc(s) à transmettre.', count($missing)));

            foreach ($missing as $index => $hash) {
                $this->client->putChunk($snapshotId, $hash, $store->get($hash));

                if ($index % 20 === 19) {
                    $this->client->reportProgress($syncId, 80 + (int) (19 * ($index + 1) / max(1, count($missing))), 'Envoi des blocs');
                }
            }

            $this->client->commitSnapshot($snapshotId);
            $output('Version validée.');
        } catch (Throwable $exception) {
            $this->logger->error('anonito : synchronisation '.$syncId.' en échec', ['exception' => $exception]);
            $this->failQuietly($syncId, $exception);

            throw $exception;
        } finally {
            $store->purge();
        }
    }

    /**
     * Chiffrement de bout en bout : la clé des blocs de l'époque en cours, enveloppée pour
     * chaque environnement de test qui a déclaré sa clé publique.
     *
     * @param  callable(string $message): void  $output
     * @return array{cipher: ChunkCipher, wrapped_keys: list<array{environment_id: int, key: string}>}
     */
    private function endToEnd(callable $output): array
    {
        $recipients = $this->client->recipients();

        if ($recipients === []) {
            throw new SyncFailure("Chiffrement de bout en bout : aucun environnement de test n'a encore déclaré sa clé publique (php artisan anonito:pair ou anonito:pull sur le poste).");
        }

        $epoch = new ContentKeyEpoch($this->workDirectory.'/encryption.json', $this->pseudonymizer);
        $contentKey = $epoch->keyFor(array_map(fn (array $recipient): int => (int) $recipient['environment_id'], $recipients));

        if ($contentKey['rotated']) {
            $output('Nouvelle clé de chiffrement des blocs : cette version est envoyée en entier.');
        }

        $wrappedKeys = array_map(fn (array $recipient): array => [
            'environment_id' => (int) $recipient['environment_id'],
            'key' => $this->keyWrapper->wrap($contentKey['key'], PublicKeyFormat::decode($recipient['public_key'])),
        ], $recipients);

        $output(sprintf('Chiffrement de bout en bout pour %d environnement(s) de test.', count($wrappedKeys)));

        return ['cipher' => new ChunkCipher($contentKey['key']), 'wrapped_keys' => $wrappedKeys];
    }

    /**
     * @param  list<TableSchema>  $localTables
     * @param  callable(string $message): void  $output
     * @return list<array<string, mixed>>
     */
    private function extract(int $syncId, RuleSet $rules, array $localTables, ChunkStore $store, callable $output, ?ChunkCipher $cipher = null): array
    {
        $local = [];

        foreach ($localTables as $table) {
            $local[$table->name] = $table;
        }

        $extractor = new TableExtractor(
            connection: $this->schema->connection(),
            anonymizer: new Anonymizer($this->pseudonymizer),
            pseudonymizer: $this->pseudonymizer,
            store: $store,
            minBytes: $this->chunking['min_bytes'] ?? 3 * 1024 * 1024,
            maxBytes: $this->chunking['max_bytes'] ?? 16 * 1024 * 1024,
            boundaryMask: $this->chunking['boundary_mask'] ?? 63,
            batchSize: $this->chunking['batch_size'] ?? 1000,
            cipher: $cipher,
        );

        $tables = $this->extractableTables($rules, $local);
        $manifest = [];

        foreach ($tables as $position => $table) {
            $result = $extractor->extract($table);
            $manifest[] = [
                'name' => $table->name,
                'primary_key' => $table->primaryKey,
                'columns' => array_map(fn (ColumnRule $column): string => $column->name, $table->extractedColumns()),
                'rows' => $result['rows'],
                'chunks' => array_map(fn (Chunk $chunk): array => $chunk->toArray(), $result['chunks']),
            ];

            $output(sprintf('%s : %d ligne(s), %d bloc(s).', $table->name, $result['rows'], count($result['chunks'])));
            $this->client->reportProgress($syncId, 5 + (int) (70 * ($position + 1) / max(1, count($tables))), 'Extraction');
        }

        return $manifest;
    }

    /**
     * Tables à extraire, limitées aux colonnes qui existent encore localement, dans l'ordre
     * des règles.
     *
     * @param  array<string, TableSchema>  $local
     * @return list<TableRules>
     */
    private function extractableTables(RuleSet $rules, array $local): array
    {
        $tables = [];

        foreach ($rules->extractedTables() as $table) {
            $schema = $local[$table->name] ?? null;

            if ($schema === null || $this->schema->isIgnored($table->name)) {
                continue;
            }

            $nullable = [];

            foreach ($schema->columns as $column) {
                $nullable[$column->name] = $column->nullable;
            }

            $present = array_values(array_filter(
                $table->withNullability($nullable)->columns,
                fn (ColumnRule $column): bool => isset($nullable[$column->name]),
            ));

            $primaryKey = $table->primaryKey !== null && array_diff($table->primaryKey, array_keys($nullable)) === []
                ? $table->primaryKey
                : $schema->primaryKey;

            $restricted = new TableRules($table->name, $present, $primaryKey);

            if ($restricted->isExtracted()) {
                $tables[] = $restricted;
            }
        }

        return $tables;
    }

    private function failQuietly(int $syncId, Throwable $exception): void
    {
        $message = $exception instanceof SyncFailure
            ? $exception->getMessage()
            : 'Erreur '.class_basename($exception).' pendant la synchronisation : voir le journal du serveur source.';

        try {
            $this->client->failSync($syncId, $message);
        } catch (Throwable) {
            // anonito fermera la synchronisation à son expiration.
        }
    }
}
