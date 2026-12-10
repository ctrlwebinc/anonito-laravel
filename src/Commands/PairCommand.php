<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Ctrlweb\Anonito\Encryption\EncryptionException;
use Ctrlweb\Anonito\Encryption\KeyPair;
use Ctrlweb\Anonito\Encryption\WorkstationKey;
use Ctrlweb\Anonito\Support\EnvironmentFile;
use Illuminate\Console\Command;
use Illuminate\Support\Carbon;
use Illuminate\Support\Sleep;

/**
 * Pairs this server or workstation with an anonito application: shows a one-time code,
 * waits for an owner to approve it, then saves the token in `.env`.
 * On a source, also generates the pseudonymization key (ANONITO_KEY), which never leaves
 * this server. On a test environment, keeps the X-Wing secret key (ANONITO_SECRET_KEY)
 * whose public key was declared with the request.
 */
class PairCommand extends Command
{
    protected $signature = 'anonito:pair
        {--name= : Name shown in anonito (default: application name and host name)}
        {--force : Replace the existing token}';

    protected $description = 'Pair this server or workstation with an anonito application';

    public function handle(AnonitoClient $client, EnvironmentFile $env, WorkstationKey $keys): int
    {
        if ($client->isConfigured() && ! $this->option('force')) {
            $this->components->warn('This workstation is already paired (ANONITO_TOKEN). Run again with --force to replace it.');

            return self::FAILURE;
        }

        $name = $this->option('name') !== null && $this->option('name') !== ''
            ? (string) $this->option('name')
            : trim(config()->string('app.name', 'Laravel').' — '.(gethostname() ?: 'workstation'));

        $keyPair = $this->keyPair($keys);

        try {
            $ticket = $client->startPairing($name, $this->applicationUrl(), $keys->publicKey($keyPair));
        } catch (AnonitoApiException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        $this->newLine();
        $this->line('  Pairing code: <options=bold>'.$ticket['code'].'</>');
        $this->line('  In anonito, open the application, "Environments" tab, and enter this code:');
        $this->line('  "Pair my workstation" for your development workstation, "Pair a package" for a server.');
        $this->line('  It expires at '.Carbon::parse($ticket['expires_at'])->setTimezone(config()->string('app.timezone', 'UTC'))->format('H:i').'.');
        $this->newLine();

        $result = $this->waitForApproval($client, $ticket['id'], $ticket['secret']);

        if ($result === null) {
            return self::FAILURE;
        }

        $env->set('ANONITO_TOKEN', $result['token']);
        $role = is_string($result['environment']['role'] ?? null) ? $result['environment']['role'] : '';

        $this->components->info(sprintf(
            'Paired: "%s" (%s), application "%s". Token saved in .env (ANONITO_TOKEN).',
            (string) ($result['environment']['name'] ?? $name),
            $role,
            (string) (is_array($result['environment']['application'] ?? null) ? ($result['environment']['application']['name'] ?? '') : ''),
        ));

        $expiresAt = $result['environment']['token_expires_at'] ?? null;

        if (is_string($expiresAt) && $expiresAt !== '') {
            $this->components->warn('This token expires on '.Carbon::parse($expiresAt)->setTimezone(config()->string('app.timezone', 'UTC'))->format('Y-m-d').': renew it in anonito before that date.');
        }

        if ($role === 'source') {
            $this->ensurePseudonymizationKey($env);
        } else {
            $this->saveEncryptionKey($keys, $keyPair);
        }

        return self::SUCCESS;
    }

    /**
     * The key pair already saved on this workstation (re-pairing), or a new one.
     */
    private function keyPair(WorkstationKey $keys): KeyPair
    {
        try {
            return $keys->current() ?? $keys->generate();
        } catch (EncryptionException) {
            $this->components->warn(WorkstationKey::ENV.' is unreadable: a new encryption key will be generated.');

            return $keys->generate();
        }
    }

    /**
     * A test environment keeps its X-Wing secret key: it opens end-to-end encrypted
     * snapshots. A source does not need it, so it does not keep it.
     */
    private function saveEncryptionKey(WorkstationKey $keys, KeyPair $keyPair): void
    {
        try {
            $current = $keys->current();
        } catch (EncryptionException) {
            $current = null;
        }

        if ($current?->secretKey === $keyPair->secretKey) {
            return;
        }

        $keys->save($keyPair);

        $this->components->info('Encryption key of this workstation saved ('.WorkstationKey::ENV.' in .env) and declared to anonito. It never leaves this workstation.');
    }

    /**
     * Polls anonito until approval. A member's workstation then waits for an owner's
     * approval (up to 24 hours): polling becomes less frequent.
     *
     * @return array{token: string, environment: array<string, mixed>}|null
     */
    private function waitForApproval(AnonitoClient $client, string $id, string $secret): ?array
    {
        $interval = max(0, (int) config('anonito.pairing.poll_interval', 3));
        $awaitingInterval = max(0, (int) config('anonito.pairing.awaiting_poll_interval', 15));
        $announced = false;

        while (true) {
            try {
                $status = $client->pollPairing($id, $secret);
            } catch (AnonitoApiException $exception) {
                $this->components->error($exception->getMessage());

                return null;
            }

            if ($status['status'] === 'approved' && isset($status['token'], $status['environment'])) {
                return ['token' => $status['token'], 'environment' => $status['environment']];
            }

            if ($status['status'] === 'awaiting_approval') {
                if (! $announced) {
                    $this->components->info('Request sent: an account owner must approve it (they are notified by email). Leave this command running.');
                    $announced = true;
                }

                Sleep::for($awaitingInterval)->seconds();

                continue;
            }

            if ($status['status'] !== 'pending') {
                $this->components->error(match ($status['status']) {
                    'expired' => $announced
                        ? 'No owner approved the request in time: run the command again.'
                        : 'The code expired before being approved: run the command again.',
                    'refused' => 'An owner refused the request from this workstation.',
                    'claimed' => 'This code has already been used: run the command again.',
                    default => 'Pairing interrupted ('.$status['status'].').',
                });

                return null;
            }

            Sleep::for($interval)->seconds();
        }
    }

    /**
     * The key is generated only once: changing it makes every pseudonymized value
     * different (the next sync sends everything again).
     */
    private function ensurePseudonymizationKey(EnvironmentFile $env): void
    {
        if (filled(config('anonito.key')) || $env->has('ANONITO_KEY')) {
            return;
        }

        $env->set('ANONITO_KEY', 'base64:'.base64_encode(random_bytes(32)));

        $this->components->warn('Pseudonymization key generated (ANONITO_KEY in .env). Back it up with your other secrets: it never leaves this server and anonito cannot recover it.');
    }

    private function applicationUrl(): ?string
    {
        $url = config('app.url');

        return is_string($url) && $url !== '' && ! str_contains($url, 'localhost') ? $url : null;
    }
}
