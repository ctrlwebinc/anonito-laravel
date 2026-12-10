<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Encryption\EncryptionException;
use Ctrlweb\Anonito\Encryption\WorkstationKey;
use Illuminate\Console\Command;

/**
 * (Test) Declares this workstation's X-Wing public key to anonito, generating it if needed.
 * For a workstation paired before end-to-end encryption, after losing
 * ANONITO_SECRET_KEY, or to change keys (`--rotate`). A snapshot is readable only
 * if the workstation's key was declared when the source sent it: `--sync` requests a
 * new sync (counts toward the plan quota).
 */
class KeyCommand extends Command
{
    protected $signature = 'anonito:key
        {--rotate : Generate a new key even if this workstation already has one}
        {--sync : Then request a sync (counts toward the plan quota)}';

    protected $description = '(Test) Declare the end-to-end encryption key of this workstation';

    public function handle(AnonitoClient $client, WorkstationKey $keys): int
    {
        if (filled(config('anonito.key'))) {
            $this->components->error('ANONITO_KEY is set: this server is a source, it does not receive snapshots.');

            return self::FAILURE;
        }

        try {
            $environment = $client->environment();

            if (($environment['role'] ?? null) === 'source') {
                $this->components->error('This token belongs to a source environment: it does not receive snapshots.');

                return self::FAILURE;
            }

            try {
                $current = $this->option('rotate') ? null : $keys->current();
            } catch (EncryptionException $exception) {
                $this->components->warn($exception->getMessage().' A new key is generated.');
                $current = null;
            }

            $keyPair = $current ?? $keys->generate();
            $client->updatePublicKey($keys->publicKey($keyPair));

            if ($current === null) {
                $keys->save($keyPair);
                $this->components->info('New encryption key saved ('.WorkstationKey::ENV.' in .env) and declared to anonito.');
            } else {
                $this->components->info('Encryption key of this workstation declared to anonito.');
            }

            if ($this->option('sync')) {
                $client->requestSync();
                $this->components->info('Sync requested: the source will run it within the next few minutes, then run php artisan anonito:pull.');
            } else {
                $this->line('  Snapshots sent before this declaration remain unreadable for this workstation: the next sync will include it (anonito:key --sync to request one).');
            }
        } catch (AnonitoApiException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        return self::SUCCESS;
    }
}
