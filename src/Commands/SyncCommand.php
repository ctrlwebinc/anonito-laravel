<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Sync\SyncRunner;
use Illuminate\Console\Command;
use Throwable;

/**
 * (Source) Réclame la synchronisation déposée par anonito et l'exécute. Planifiée toutes
 * les cinq minutes par le package : sans synchronisation en attente, un seul appel léger.
 */
class SyncCommand extends Command
{
    protected $signature = 'anonito:sync {--request : Demander d\'abord une synchronisation manuelle (quota du forfait)}';

    protected $description = '(Source) Exécute la synchronisation en attente : extraction, anonymisation et envoi';

    public function handle(AnonitoClient $client): int
    {
        if (! filled(config('anonito.key'))) {
            $this->components->error('ANONITO_KEY est absente : ce serveur n\'est pas une source appariée (php artisan anonito:pair).');

            return self::FAILURE;
        }

        try {
            if ($this->option('request')) {
                $client->requestSync();
            }

            $sync = $this->laravel->make(SyncRunner::class)
                ->runPending(fn (string $message) => $this->components->info($message));
        } catch (AnonitoApiException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        } catch (Throwable $exception) {
            $this->components->error('Synchronisation en échec : '.$exception->getMessage());

            return self::FAILURE;
        }

        if ($sync === null) {
            $this->components->info('Aucune synchronisation en attente.');
        }

        return self::SUCCESS;
    }
}
