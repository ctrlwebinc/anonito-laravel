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
 * (Test, poste de développement) Remplace les tables de la base locale par la dernière
 * version anonymisée, ou par celle demandée. Refuse de tourner sur une source ou en
 * production. `--login` réécrit, en local seulement, le courriel et le mot de passe d'un
 * compte pour pouvoir se connecter à la copie.
 */
class PullCommand extends Command
{
    protected $signature = 'anonito:pull
        {--snapshot= : Identifiant de la version (défaut : la plus récente)}
        {--tables=* : Ne restaurer que ces tables}
        {--login= : Courriel de connexion locale à écrire sur un compte de la copie}
        {--password= : Mot de passe de connexion locale (défaut : ANONITO_LOCAL_PASSWORD ou « password »)}
        {--user-id= : Compte à réécrire (défaut : le premier de la table)}
        {--purge : Effacer la copie locale et le cache des blocs, sans rien télécharger}
        {--force : Ne pas demander de confirmation}';

    protected $description = '(Test) Restaure la version anonymisée dans la base locale';

    public function handle(AnonitoClient $client, WorkstationKey $keys): int
    {
        if (filled(config('anonito.key'))) {
            $this->components->error('ANONITO_KEY est définie : ce serveur est une source. anonito:pull écraserait ses données réelles et refuse de tourner.');

            return self::FAILURE;
        }

        if ($this->laravel->environment('production')) {
            $this->components->error('APP_ENV=production : anonito:pull refuse de remplacer une base de production.');

            return self::FAILURE;
        }

        $connection = $this->connection();

        if ($this->option('purge')) {
            return $this->purge($connection);
        }

        try {
            $environment = $client->environment();

            if (($environment['role'] ?? null) === 'source') {
                $this->components->error('Ce jeton appartient à un environnement source : anonito:pull refuse de tourner.');

                return self::FAILURE;
            }

            $snapshotId = $this->option('snapshot');
            $snapshot = $this->fetchSnapshot($client, is_numeric($snapshotId) ? (int) $snapshotId : null, $environment);

            if ($snapshot === null) {
                return self::FAILURE;
            }

            $cipher = $this->chunkCipher($snapshot, $keys);

            $this->components->info(sprintf('Version %s (%s), base « %s ».', $snapshot['version'] ?? '?', $snapshot['committed_at'] ?? '?', $connection->getDatabaseName()));

            if (! $this->option('force') && ! $this->confirm('Les tables de la version seront vidées puis remplies dans la base locale. Continuer ?')) {
                $this->components->warn('Restauration annulée.');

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
        $this->components->info(sprintf('%d table(s), %d ligne(s) restaurées.', count($result['tables']), $result['rows']));

        $login = $this->option('login') ?? config('anonito.local_login.email');

        if (is_string($login) && $login !== '') {
            return $this->writeLocalLogin($connection, $login);
        }

        return self::SUCCESS;
    }

    /**
     * La version demandée, ou null (message déjà affiché). Le `409` d'une version chiffrée
     * de bout en bout sans clé pour ce poste devient une marche à suivre.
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
                ? 'Cette version a été chiffrée avant que la clé de ce poste soit déclarée : demandez une synchronisation (php artisan anonito:key --sync), puis relancez anonito:pull.'
                : 'Cette version est chiffrée de bout en bout et ce poste n\'a pas déclaré de clé : lancez php artisan anonito:key --sync, puis relancez anonito:pull.');

            return null;
        }

        if ($snapshot === null) {
            $this->components->error('Aucune version disponible pour cette application.');
        }

        return $snapshot;
    }

    /**
     * La clé des blocs d'une version chiffrée de bout en bout, désenveloppée avec la clé
     * secrète de ce poste ; null pour une version chiffrée au repos.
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
            throw new RestoreFailure('Cette version est chiffrée de bout en bout, mais anonito n\'a pas renvoyé de clé pour ce poste.');
        }

        try {
            return $keys->unwrapChunkCipher($wrappedKey);
        } catch (EncryptionException $exception) {
            throw new RestoreFailure($exception->getMessage().' Si ce poste a perdu ou changé sa clé : php artisan anonito:key --sync.', previous: $exception);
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
     * Réécrit, dans la base locale seulement, le courriel et le mot de passe d'un compte.
     */
    private function writeLocalLogin(Connection $connection, string $email): int
    {
        $table = config()->string('anonito.local_login.table', 'users');
        $key = config()->string('anonito.local_login.key', 'id');
        $userId = $this->option('user-id') ?? $connection->table($table)->min($key);

        if ($userId === null || ! $connection->table($table)->where($key, $userId)->exists()) {
            $this->components->warn(sprintf('Connexion locale : aucun compte trouvé dans « %s ».', $table));

            return self::FAILURE;
        }

        $password = $this->option('password') ?? config('anonito.local_login.password');
        $password = is_string($password) && $password !== '' ? $password : 'password';

        $connection->table($table)->where($key, $userId)->update([
            config()->string('anonito.local_login.email_column', 'email') => $email,
            config()->string('anonito.local_login.password_column', 'password') => Hash::make($password),
        ]);

        $this->components->info(sprintf('Connexion locale : compte %s → %s (mot de passe défini en local seulement).', (string) $userId, $email));

        return self::SUCCESS;
    }

    private function purge(Connection $connection): int
    {
        $state = $this->lastRestore();
        $tables = $state['tables'] ?? [];

        if (! $this->option('force') && ! $this->confirm(sprintf('Vider %d table(s) restaurée(s) et effacer le cache des blocs ?', count($tables)))) {
            $this->components->warn('Purge annulée.');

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

        $this->components->info(sprintf('Copie effacée : %d table(s) vidée(s), cache supprimé.', count($tables)));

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
