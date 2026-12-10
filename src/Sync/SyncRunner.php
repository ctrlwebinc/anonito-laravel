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
 * Runs a claimed sync (source): declares the schema, reads the rules, extracts and
 * anonymizes each table into chunks, sends the manifest, then only the chunks anonito does
 * not have yet, and commits the snapshot. On error, the sync is closed as failed with a
 * generic message: the details (which may contain data, such as an SQL error) stay in this
 * server's log.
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
     * Claims and runs the pending sync, if there is one.
     *
     * @param  (callable(string $message): void)|null  $output
     * @return array<string, mixed>|null the processed sync, or null if there was nothing to do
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
            $this->client->reportProgress($syncId, 2, 'Schema declared');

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
            $output(sprintf('Manifest sent: %d chunk(s) to upload.', count($missing)));

            foreach ($missing as $index => $hash) {
                $this->client->putChunk($snapshotId, $hash, $store->get($hash));

                if ($index % 20 === 19) {
                    $this->client->reportProgress($syncId, 80 + (int) (19 * ($index + 1) / max(1, count($missing))), 'Uploading chunks');
                }
            }

            $this->client->commitSnapshot($snapshotId);
            $output('Snapshot committed.');
        } catch (Throwable $exception) {
            $this->logger->error('anonito: sync '.$syncId.' failed', ['exception' => $exception]);
            $this->failQuietly($syncId, $exception);

            throw $exception;
        } finally {
            $store->purge();
        }
    }

    /**
     * End-to-end encryption: the chunk key of the current epoch, wrapped for each test
     * environment that has declared its public key.
     *
     * @param  callable(string $message): void  $output
     * @return array{cipher: ChunkCipher, wrapped_keys: list<array{environment_id: int, key: string}>}
     */
    private function endToEnd(callable $output): array
    {
        $recipients = $this->client->recipients();

        if ($recipients === []) {
            throw new SyncFailure('End-to-end encryption: no test environment has declared its public key yet (php artisan anonito:pair or anonito:pull on the workstation).');
        }

        $epoch = new ContentKeyEpoch($this->workDirectory.'/encryption.json', $this->pseudonymizer);
        $contentKey = $epoch->keyFor(array_map(fn (array $recipient): int => (int) $recipient['environment_id'], $recipients));

        if ($contentKey['rotated']) {
            $output('New chunk encryption key: this snapshot is uploaded in full.');
        }

        $wrappedKeys = array_map(fn (array $recipient): array => [
            'environment_id' => (int) $recipient['environment_id'],
            'key' => $this->keyWrapper->wrap($contentKey['key'], PublicKeyFormat::decode($recipient['public_key'])),
        ], $recipients);

        $output(sprintf('End-to-end encryption for %d test environment(s).', count($wrappedKeys)));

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

            $output(sprintf('%s: %d row(s), %d chunk(s).', $table->name, $result['rows'], count($result['chunks'])));
            $this->client->reportProgress($syncId, 5 + (int) (70 * ($position + 1) / max(1, count($tables))), 'Extraction');
        }

        return $manifest;
    }

    /**
     * Tables to extract, limited to the columns that still exist locally, in rule order.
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
            : class_basename($exception).' during the sync: see the source server log.';

        try {
            $this->client->failSync($syncId, $message);
        } catch (Throwable) {
            // anonito will close the sync when it expires.
        }
    }
}
