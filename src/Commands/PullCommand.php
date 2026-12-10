<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Encryption\ChunkCipher;
use Ctrlweb\Anonito\Encryption\EncryptionException;
use Ctrlweb\Anonito\Encryption\WorkstationKey;
use Ctrlweb\Anonito\Restore\RestoreFailure;
use Ctrlweb\Anonito\Restore\SnapshotRestorer;
use Ctrlweb\Anonito\Restore\TableReplacer;
use Ctrlweb\Anonito\Snapshot\ChunkStore;
use Illuminate\Console\Command;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

/**
 * (Test, workstation) Replaces the tables of the local database with the latest anonymized
 * snapshot, or with the requested one. Refuses to run on a source or in production.
 * `--login` rewrites, locally only, the email and password of an account so you can log in
 * to the copy.
 */
class PullCommand extends Command
{
    protected $signature = 'anonito:pull
        {--snapshot= : Snapshot ID (default: the latest)}
        {--tables=* : Only restore these tables}
        {--login= : Local login email to write on an account of the copy}
        {--password= : Local login password (default: ANONITO_LOCAL_PASSWORD or "password")}
        {--user-id= : Account to rewrite (default: the first one in the table)}
        {--purge : Wipe the local copy and the chunk cache, without downloading anything}
        {--force : Do not ask for confirmation}';

    protected $description = '(Test) Restore the anonymized snapshot into the local database';

    public function handle(AnonitoClient $client, WorkstationKey $keys): int
    {
        if (filled(config('anonito.key'))) {
            $this->components->error('ANONITO_KEY is set: this server is a source. anonito:pull would overwrite its real data and refuses to run.');

            return self::FAILURE;
        }

        if ($this->laravel->environment('production')) {
            $this->components->error('APP_ENV=production: anonito:pull refuses to replace a production database.');

            return self::FAILURE;
        }

        $connection = $this->connection();

        if ($this->option('purge')) {
            return $this->purge($connection);
        }

        try {
            $environment = $client->environment();

            if (($environment['role'] ?? null) === 'source') {
                $this->components->error('This token belongs to a source environment: anonito:pull refuses to run.');

                return self::FAILURE;
            }

            $snapshotId = $this->option('snapshot');
            $snapshot = $this->fetchSnapshot($client, is_numeric($snapshotId) ? (int) $snapshotId : null, $environment);

            if ($snapshot === null) {
                return self::FAILURE;
            }

            $cipher = $this->chunkCipher($snapshot, $keys);

            $this->components->info(sprintf('Snapshot %s (%s), database "%s".', $snapshot['version'] ?? '?', $snapshot['committed_at'] ?? '?', $connection->getDatabaseName()));

            if (! $this->option('force') && ! $this->confirm('The snapshot tables will be emptied, then filled in the local database. Continue?')) {
                $this->components->warn('Restore cancelled.');

                return self::FAILURE;
            }

            /** @var list<string> $tables */
            $tables = array_values(array_filter((array) $this->option('tables'), 'is_string'));
            $result = $this->restorer($client, $connection)->restore($snapshot, $tables, fn (string $message) => $this->line('  '.$message), $cipher);
        } catch (AnonitoApiException|RestoreFailure $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        $this->rememberRestore($snapshot, $result['tables']);
        $this->components->info(sprintf('%d table(s), %d row(s) restored.', count($result['tables']), $result['rows']));

        $login = $this->option('login') ?? config('anonito.local_login.email');

        if (is_string($login) && $login !== '') {
            return $this->writeLocalLogin($connection, $login);
        }

        return self::SUCCESS;
    }

    /**
     * The requested snapshot, or null (message already displayed). The `409` of an
     * end-to-end encrypted snapshot without a key for this workstation becomes instructions.
     *
     * @param  array<string, mixed>  $environment
     * @return array<string, mixed>|null
     */
    private function fetchSnapshot(AnonitoClient $client, ?int $id, array $environment): ?array
    {
        try {
            $snapshot = $client->snapshot($id);
        } catch (AnonitoApiException $exception) {
            if ($exception->status !== 409) {
                throw $exception;
            }

            $this->components->error(($environment['has_public_key'] ?? false) === true
                ? 'This snapshot was encrypted before this workstation\'s key was declared: request a sync (php artisan anonito:key --sync), then run anonito:pull again.'
                : 'This snapshot is end-to-end encrypted and this workstation has not declared a key: run php artisan anonito:key --sync, then run anonito:pull again.');

            return null;
        }

        if ($snapshot === null) {
            $this->components->error('No snapshot available for this application.');
        }

        return $snapshot;
    }

    /**
     * The chunk key of an end-to-end encrypted snapshot, unwrapped with this workstation's
     * secret key; null for a snapshot encrypted at rest.
     *
     * @param  array<string, mixed>  $snapshot
     */
    private function chunkCipher(array $snapshot, WorkstationKey $keys): ?ChunkCipher
    {
        if (($snapshot['encryption'] ?? null) !== 'end_to_end') {
            return null;
        }

        $wrappedKey = $snapshot['wrapped_key'] ?? null;

        if (! is_string($wrappedKey) || $wrappedKey === '') {
            throw new RestoreFailure('This snapshot is end-to-end encrypted, but anonito did not return a key for this workstation.');
        }

        try {
            return $keys->unwrapChunkCipher($wrappedKey);
        } catch (EncryptionException $exception) {
            throw new RestoreFailure($exception->getMessage().' If this workstation lost or changed its key: php artisan anonito:key --sync.', previous: $exception);
        }
    }

    private function connection(): Connection
    {
        /** @var Connection */
        return DB::connection(is_string(config('anonito.connection')) ? config('anonito.connection') : null);
    }

    private function restorer(AnonitoClient $client, Connection $connection): SnapshotRestorer
    {
        return new SnapshotRestorer($client, $connection, new ChunkStore($this->cacheDirectory()));
    }

    /**
     * Rewrites, in the local database only, the email and password of an account.
     */
    private function writeLocalLogin(Connection $connection, string $email): int
    {
        $table = config()->string('anonito.local_login.table', 'users');
        $key = config()->string('anonito.local_login.key', 'id');
        $userId = $this->option('user-id') ?? $connection->table($table)->min($key);

        if ($userId === null || ! $connection->table($table)->where($key, $userId)->exists()) {
            $this->components->warn(sprintf('Local login: no account found in "%s".', $table));

            return self::FAILURE;
        }

        $password = $this->option('password') ?? config('anonito.local_login.password');
        $password = is_string($password) && $password !== '' ? $password : 'password';

        $connection->table($table)->where($key, $userId)->update([
            config()->string('anonito.local_login.email_column', 'email') => $email,
            config()->string('anonito.local_login.password_column', 'password') => Hash::make($password),
        ]);

        $this->components->info(sprintf('Local login: account %s → %s (password set locally only).', (string) $userId, $email));

        return self::SUCCESS;
    }

    private function purge(Connection $connection): int
    {
        $state = $this->lastRestore();
        $tables = $state['tables'] ?? [];

        if (! $this->option('force') && ! $this->confirm(sprintf('Empty %d restored table(s) and delete the chunk cache?', count($tables)))) {
            $this->components->warn('Purge cancelled.');

            return self::FAILURE;
        }

        $builder = $connection->getSchemaBuilder();
        $present = array_values(array_filter($tables, fn (string $table): bool => $builder->hasTable($table)));

        try {
            (new TableReplacer($connection))->replace($present, function (): void {});
        } catch (RestoreFailure $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        (new ChunkStore($this->cacheDirectory()))->purge();
        @unlink($this->stateFile());

        $this->components->info(sprintf('Copy wiped: %d table(s) emptied, cache deleted.', count($tables)));

        return self::SUCCESS;
    }

    /**
     * @param  array<string, mixed>  $snapshot
     * @param  list<string>  $tables
     */
    private function rememberRestore(array $snapshot, array $tables): void
    {
        $previous = $this->lastRestore()['tables'] ?? [];
        $directory = dirname($this->stateFile());

        if (! is_dir($directory)) {
            @mkdir($directory, 0700, true);
        }

        file_put_contents($this->stateFile(), json_encode([
            'snapshot' => $snapshot['id'] ?? null,
            'version' => $snapshot['version'] ?? null,
            'restored_at' => now()->toIso8601String(),
            'tables' => array_values(array_unique([...$previous, ...$tables])),
        ], JSON_PRETTY_PRINT));
    }

    /**
     * @return array{tables?: list<string>}
     */
    private function lastRestore(): array
    {
        $contents = @file_get_contents($this->stateFile());
        $state = is_string($contents) ? json_decode($contents, true) : null;

        if (! is_array($state) || ! is_array($state['tables'] ?? null)) {
            return [];
        }

        return ['tables' => array_values(array_filter($state['tables'], 'is_string'))];
    }

    private function cacheDirectory(): string
    {
        return config()->string('anonito.storage_path').'/cache';
    }

    private function stateFile(): string
    {
        return config()->string('anonito.storage_path').'/last-restore.json';
    }
}
