<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Sync\SyncRunner;
use Illuminate\Console\Command;
use Throwable;

/**
 * (Source) Claims the sync queued by anonito and runs it. Scheduled every five minutes by
 * the package: with no pending sync, a single lightweight call.
 */
class SyncCommand extends Command
{
    protected $signature = 'anonito:sync {--request : Request a manual sync first (counts against the plan quota)}';

    protected $description = '(Source) Run the pending sync: extraction, anonymization and upload';

    public function handle(AnonitoClient $client): int
    {
        if (! filled(config('anonito.key'))) {
            $this->components->error('ANONITO_KEY is missing: this server is not a paired source (php artisan anonito:pair).');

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
            $this->components->error('Sync failed: '.$exception->getMessage());

            return self::FAILURE;
        }

        if ($sync === null) {
            $this->components->info('No pending sync.');
        }

        return self::SUCCESS;
    }
}
