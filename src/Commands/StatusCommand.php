<?php

declare(strict_types=1);

namespace Ctrlweb\Anonito\Commands;

use Ctrlweb\Anonito\Client\AnonitoApiException;
use Ctrlweb\Anonito\Client\AnonitoClient;
use Illuminate\Console\Command;

/**
 * Checks the connection to anonito and describes the paired environment.
 */
class StatusCommand extends Command
{
    protected $signature = 'anonito:status';

    protected $description = 'Check the connection to anonito and describe the paired environment';

    public function handle(AnonitoClient $client): int
    {
        try {
            $environment = $client->environment();
        } catch (AnonitoApiException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        /** @var array<string, mixed> $application */
        $application = is_array($environment['application'] ?? null) ? $environment['application'] : [];
        $role = (string) ($environment['role'] ?? '');

        $this->components->twoColumnDetail('Environment', (string) ($environment['name'] ?? ''));
        $this->components->twoColumnDetail('Role', $role);
        $this->components->twoColumnDetail('Application', (string) ($application['name'] ?? ''));
        $this->components->twoColumnDetail('Encryption', (string) ($application['snapshot_encryption'] ?? ''));
        $this->components->twoColumnDetail('API version', (string) ($environment['api_version'] ?? ''));

        if ($role === 'source') {
            $this->components->twoColumnDetail('Pseudonymization key', filled(config('anonito.key')) ? 'present' : '<fg=red>missing</>');
        }

        return self::SUCCESS;
    }
}
